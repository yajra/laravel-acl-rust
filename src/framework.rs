//! SQLite-backed authorization for Laravel 0.3.0. Read from the current transaction
//! for each decision so a revoked grant cannot survive in a long-lived worker.
use crate::{Acl, Changes, Id, Permission, Role, Rule, Target};
use laravel::{
    Error, Result,
    container::Registrar,
    db::{self, Transaction},
    foundation::ServiceProvider,
    http::{IntoResponse, Next, Request, Response},
};

db::migrations!(fn migrations = "database/migrations");

/// Registers [`DatabaseAcl`] and the ACL migration with Laravel for Rust.
///
/// Enable the `framework` feature and configure SQLite as the default connection.
/// Run your application's users migration before the ACL migration.
///
/// ```no_run
/// use laravel_acl::framework::AclServiceProvider;
///
/// fn main() -> std::process::ExitCode {
///     laravel::Application::configure()
///         .with_providers(|providers| {
///             providers.add(AclServiceProvider);
///         })
///         .run()
/// }
/// ```
pub struct AclServiceProvider;
impl ServiceProvider for AclServiceProvider {
    fn register(&self, app: &mut Registrar) {
        app.instance(DatabaseAcl);
        app.migrations().add(migrations());
    }
}

/// SQLite-backed role and permission operations registered by [`AclServiceProvider`].
///
/// Inject this service in handlers. Use [`Self::snapshot`] for one authenticated
/// user at a time and read a new snapshot after changing grants or memberships.
pub struct DatabaseAcl;

fn sql_id(id: Id) -> Result<i64> {
    Ok(id.try_into()?)
}
fn model_error(error: crate::Error) -> Error {
    Error::msg(format!("ACL: {error:?}"))
}

#[derive(Clone, Copy)]
enum Relation {
    Membership,
    Direct,
    Inherited,
}
impl Relation {
    fn permissions(target: Target) -> (Self, Id) {
        match target {
            Target::Role(r) => (Self::Inherited, r),
            Target::User(u) => (Self::Direct, u),
        }
    }
    fn select_sql(self) -> &'static str {
        match self {
            Self::Membership => "SELECT role_id FROM role_user WHERE user_id=? ORDER BY id",
            Self::Direct => "SELECT permission_id FROM permission_user WHERE user_id=? ORDER BY id",
            Self::Inherited => {
                "SELECT permission_id FROM permission_role WHERE role_id=? ORDER BY id"
            }
        }
    }
    async fn insert(self, tx: &mut Transaction<'_>, owner: i64, id: i64) -> Result<()> {
        let sql = match self {
            Self::Membership => {
                "INSERT INTO role_user(user_id,role_id,created_at,updated_at) VALUES(?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)"
            }
            Self::Direct => {
                "INSERT INTO permission_user(user_id,permission_id,created_at,updated_at) VALUES(?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)"
            }
            Self::Inherited => {
                "INSERT INTO permission_role(role_id,permission_id,created_at,updated_at) VALUES(?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)"
            }
        };
        tx.query(sql).bind(owner).bind(id).insert().await?;
        Ok(())
    }
    async fn remove(self, tx: &mut Transaction<'_>, owner: i64, id: i64) -> Result<u64> {
        let sql = match self {
            Self::Membership => "DELETE FROM role_user WHERE user_id=? AND role_id=?",
            Self::Direct => "DELETE FROM permission_user WHERE user_id=? AND permission_id=?",
            Self::Inherited => "DELETE FROM permission_role WHERE role_id=? AND permission_id=?",
        };
        tx.query(sql).bind(owner).bind(id).delete().await
    }
    async fn resolve(self, tx: &mut Transaction<'_>, slug: &str) -> Result<Option<i64>> {
        let sql = match self {
            Self::Membership => "SELECT id FROM roles WHERE slug=?",
            _ => "SELECT id FROM permissions WHERE slug=?",
        };
        tx.query(sql).bind(slug).scalar::<i64>().await
    }
    async fn sync(self, owner: Id, ids: &[Id], detaching: bool) -> Result<Changes> {
        let key = sql_id(owner)?;
        db::transaction(async |tx| {
            let mut pivot = crate::Pivot::default();
            for row in tx.query(self.select_sql()).bind(key).select().await? {
                pivot.0.push((owner, row.try_get::<i64>(0)?.try_into()?));
            }
            let changes = pivot.sync(owner, false, ids, detaching);
            for &id in &changes.detached {
                self.remove(tx, key, sql_id(id)?).await?;
            }
            for &id in &changes.attached {
                self.insert(tx, key, sql_id(id)?).await?;
            }
            Ok(changes)
        })
        .await
    }
}

impl DatabaseAcl {
    pub async fn create_resource(&self, resource: &str, system: bool) -> Result<Vec<Permission>> {
        let mut definitions = Acl::default();
        definitions
            .create_resource(resource, system)
            .map_err(model_error)?;
        const INSERT: &str = "INSERT INTO permissions
            (name,slug,resource,system,created_at,updated_at)
            VALUES(?,?,?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)
            ON CONFLICT(slug) DO NOTHING RETURNING id";
        db::transaction(async move |tx| {
            let mut created = Vec::new();
            for mut p in definitions.permissions {
                let id = tx
                    .query(INSERT)
                    .bind(p.name.as_str())
                    .bind(p.slug.as_str())
                    .bind(p.resource.as_str())
                    .bind(p.system)
                    .scalar::<i64>()
                    .await?;
                if let Some(id) = id {
                    p.id = id.try_into()?;
                    created.push(p);
                }
            }
            Ok(created)
        })
        .await
    }

    pub async fn create_role(&self, name: &str, slug: &str) -> Result<Id> {
        if slug.trim().is_empty() {
            return Err(model_error(crate::Error::InvalidSlug));
        }
        let id = db::query!(
            "INSERT INTO roles(name,slug,created_at,updated_at)
             VALUES({name},{slug},CURRENT_TIMESTAMP,CURRENT_TIMESTAMP) RETURNING id"
        )
        .scalar::<i64>()
        .await?
        .ok_or_else(|| Error::msg("Role insert failed"))?;
        Ok(id.try_into()?)
    }

    pub async fn attach_role(&self, user: Id, slug: &str) -> Result<()> {
        db::transaction(async |tx| {
            let id = Relation::Membership
                .resolve(tx, slug)
                .await?
                .ok_or_else(|| model_error(crate::Error::UnknownRole))?;
            Relation::Membership.insert(tx, sql_id(user)?, id).await
        })
        .await
    }
    pub async fn revoke_role(&self, user: Id, slug: &str) -> Result<u64> {
        db::transaction(async |tx| {
            let id = Relation::Membership
                .resolve(tx, slug)
                .await?
                .ok_or_else(|| model_error(crate::Error::UnknownRole))?;
            Relation::Membership.remove(tx, sql_id(user)?, id).await
        })
        .await
    }
    pub async fn grant(&self, target: Target, slug: &str) -> Result<()> {
        if !self.grant_by_slug(target, slug).await? {
            return Err(model_error(crate::Error::UnknownPermission));
        }
        Ok(())
    }
    /// A missing slug is a no-op, as in grantPermissionBySlug.
    pub async fn grant_by_slug(&self, target: Target, slug: &str) -> Result<bool> {
        let (rel, owner) = Relation::permissions(target);
        db::transaction(async |tx| {
            let Some(id) = rel.resolve(tx, slug).await? else {
                return Ok(false);
            };
            rel.insert(tx, sql_id(owner)?, id).await?;
            Ok(true)
        })
        .await
    }
    pub async fn revoke(&self, target: Target, slug: &str) -> Result<u64> {
        let (rel, owner) = Relation::permissions(target);
        db::transaction(async |tx| {
            let id = rel
                .resolve(tx, slug)
                .await?
                .ok_or_else(|| model_error(crate::Error::UnknownPermission))?;
            rel.remove(tx, sql_id(owner)?, id).await
        })
        .await
    }
    pub async fn sync_roles(&self, user: Id, roles: &[Id], detaching: bool) -> Result<Changes> {
        Relation::Membership.sync(user, roles, detaching).await
    }
    pub async fn sync_permissions(
        &self,
        target: Target,
        ids: &[Id],
        detaching: bool,
    ) -> Result<Changes> {
        let (rel, owner) = Relation::permissions(target);
        rel.sync(owner, ids, detaching).await
    }

    /// Load a consistent, short-lived snapshot for one authenticated user or the guest role.
    /// Never reuse it across requests or for a different user.
    pub async fn snapshot(&self, user: Option<Id>) -> Result<Acl> {
        const ROLES: &str = "SELECT id,name,slug,description,system FROM roles
            WHERE slug='guest' OR id IN (SELECT role_id FROM role_user WHERE user_id=?)
            ORDER BY id";
        const INHERITED: &str = "SELECT role_id,permission_id FROM permission_role
            WHERE role_id IN (SELECT role_id FROM role_user WHERE user_id=?
                              UNION SELECT id FROM roles WHERE slug='guest')
            ORDER BY id";
        // Include policy definitions even if the principal has no direct grants.
        const PERMISSIONS: &str =
            "SELECT id,name,slug,resource,system FROM permissions ORDER BY id";
        let key = user.map(sql_id).transpose()?;
        db::transaction(async |tx| {
            let mut acl = Acl::default();
            for row in tx.query(ROLES).bind(key).select().await? {
                let id = row.try_get::<i64>("id")?.try_into()?;
                acl.roles.push(Role {
                    id,
                    name: row.try_get("name")?,
                    slug: row.try_get("slug")?,
                    description: row.try_get("description")?,
                    system: row.try_get("system")?,
                });
                acl.next_role = id;
            }
            for row in tx.query(PERMISSIONS).select().await? {
                let id = row.try_get::<i64>("id")?.try_into()?;
                acl.permissions.push(Permission {
                    id,
                    name: row.try_get("name")?,
                    slug: row.try_get("slug")?,
                    resource: row.try_get("resource")?,
                    system: row.try_get("system")?,
                });
                acl.next_permission = id;
            }
            if let (Some(u), Some(k)) = (user, key) {
                for (rel, pivot) in [
                    (Relation::Membership, &mut acl.user_roles),
                    (Relation::Direct, &mut acl.user_permissions),
                ] {
                    for row in tx.query(rel.select_sql()).bind(k).select().await? {
                        pivot.0.push((u, row.try_get::<i64>(0)?.try_into()?));
                    }
                }
            }
            for row in tx.query(INHERITED).bind(key).select().await? {
                let role = row.try_get::<i64>(0)?.try_into()?;
                let permission = row.try_get::<i64>(1)?.try_into()?;
                acl.role_permissions.0.push((role, permission));
            }
            acl.refresh();
            Ok(acl)
        })
        .await
    }

    pub async fn allows(&self, user: Option<Id>, ability: &str) -> Result<bool> {
        if user.is_none() {
            return Ok(false);
        }
        Ok(self.snapshot(user).await?.allows(user, ability))
    }
    /// Call from route middleware after resolving the application's authenticated model.
    pub async fn handle(
        &self,
        user: Option<Id>,
        rule: Rule<'_>,
        request: Request,
        next: Next,
    ) -> Result<Response> {
        let acl = if user.is_some() {
            self.snapshot(user).await?
        } else {
            Acl::default()
        };
        match acl.authorize(user, rule, request.ajax()) {
            Ok(()) => Ok(next.run(request).await),
            Err(d) => Ok(match d.json {
                Some(json) => json
                    .with_status(d.status)
                    .with_header("content-type", "application/json"),
                None => d.message.with_status(d.status),
            }),
        }
    }
}
