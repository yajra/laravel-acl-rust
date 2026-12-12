use laravel::{
    auth::{Auth, Authenticatable, RememberToken, policy},
    console::{Console, command},
    db,
    hash::PasswordHash,
    http::{Next, middleware},
    model::{self, model},
    prelude::*,
    testing::MakesHttpRequests,
};
use laravel_acl::{
    Acl, Rule, Target,
    framework::{AclServiceProvider, DatabaseAcl},
};

#[model]
#[derive(Authenticatable)]
pub struct User {
    pub id: i64,
    pub email: String,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
}

pub struct PostPolicy;
#[policy]
impl PostPolicy {
    pub fn create(user: &User, acl: &Acl) -> bool {
        acl.allows(user.id.try_into().ok(), "create-posts")
    }
}

#[middleware]
async fn require_acl(
    auth: Auth<User>,
    acl: Inject<DatabaseAcl>,
    request: Request,
    next: Next,
    rule: Rule<'static>,
) -> laravel::Result<Response> {
    let user = auth
        .user()
        .await?
        .map(|u| u64::try_from(u.id))
        .transpose()?;
    acl.handle(user, rule, request, next).await
}

async fn posts(
    auth: Auth<User>,
    service: Inject<DatabaseAcl>,
) -> laravel::Result<laravel::view::View> {
    let user = auth.user().await?;
    let id = user.as_ref().map(|u| u64::try_from(u.id)).transpose()?;
    let acl = service.snapshot(id).await?;
    let editor = acl.role_directive(id, "editor");
    let via_role = acl.can_at_least(id, &["create-posts"]);
    let allowed = match user {
        Some(u) => u.can(PostPolicy::create, &acl).await?,
        None => false,
    };
    Ok(view("acl-demo::posts", data! {editor,allowed,via_role}))
}

db::migrations!(fn migrations = "database/migrations");

fn configure() -> laravel::foundation::ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("DB_CONNECTION", "sqlite"),
            ("DATABASE_URL", "sqlite::memory:"),
        ])
        .with_providers(|p| {
            p.add(AclServiceProvider);
        })
        .with_migrations(migrations())
        .refresh_database()
        .with_auth(|auth, _| {
            auth.session::<model::Users<User>>();
        })
        .with_views(|views, _| {
            views.namespace("acl-demo", laravel::embed!("resources/views"));
        })
        .with_services(|services| {
            services.discover(env!("CARGO_CRATE_NAME"));
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/posts", posts);
                for (path, rule) in [
                    ("/role", Rule::Role("admin|editor")),
                    ("/permission", Rule::Permission("create-posts")),
                    ("/any", Rule::CanAtLeast("create-posts,other")),
                ] {
                    route
                        .get(path, async || "Pass")
                        .middleware(require_acl(rule));
                }
            });
        })
}

async fn seed(acl: &DatabaseAcl) -> laravel::Result<(User, u64)> {
    db::query!("INSERT INTO users(id,email,password) VALUES(7,'editor@example.test','disabled')")
        .insert()
        .await?;
    let user = User::find_or_fail(7).await?;
    let role = acl.create_role("Editor", "editor").await?;
    acl.attach_role(7, "editor").await?;
    let rows = acl.create_resource("Posts", false).await?;
    assert_eq!(
        rows.iter().map(|p| p.slug.as_str()).collect::<Vec<_>>(),
        [
            "viewAny-posts",
            "view-posts",
            "create-posts",
            "update-posts",
            "delete-posts"
        ]
    );
    assert!(rows.iter().all(|p| !p.system));
    assert!(acl.create_resource("Posts", false).await?.is_empty());
    Ok((user, role))
}

/// Exercise the ACL on an isolated SQLite database.
#[command("acl:demo")]
async fn demo(
    app: &Application,
    acl: Inject<DatabaseAcl>,
    console: &mut Console,
) -> laravel::Result<()> {
    let (user, role) = seed(&acl).await?;
    app.get("/permission")
        .acting_as(&user)
        .await
        .assert_status(401);
    acl.grant(Target::Role(role), "create-posts").await?;
    app.get("/permission")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Pass");
    acl.revoke(Target::Role(role), "create-posts").await?;
    app.get("/permission")
        .acting_as(&user)
        .await
        .assert_status(401);
    console.success("SQLite authorization: denied, granted, revoked (401, 200, 401)");
    Ok(())
}
fn main() -> std::process::ExitCode {
    configure().run()
}

#[cfg(test)]
mod tests;
