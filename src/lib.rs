#![doc = include_str!("../README.md")]
mod access;
pub use access::*;
use std::collections::BTreeSet;

pub type Id = u64;
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Permission {
    pub id: Id,
    pub name: String,
    pub slug: String,
    pub resource: String,
    pub system: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Role {
    pub id: Id,
    pub name: String,
    pub slug: String,
    pub description: Option<String>,
    pub system: bool,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    UnknownRole,
    UnknownPermission,
    DuplicateSlug,
    InvalidSlug,
    UnsupportedResource,
}
#[derive(Clone, Copy, Debug)]
pub enum Key<'a> {
    Id(Id),
    Slug(&'a str),
    RoleModel(Id),
    PermissionModel(Id),
}
impl<'a> From<&'a str> for Key<'a> {
    fn from(s: &'a str) -> Self {
        Self::Slug(s)
    }
}
impl From<Id> for Key<'_> {
    fn from(id: Id) -> Self {
        Self::Id(id)
    }
}
impl From<&Role> for Key<'_> {
    fn from(r: &Role) -> Self {
        Self::RoleModel(r.id)
    }
}
impl From<&Permission> for Key<'_> {
    fn from(p: &Permission) -> Self {
        Self::PermissionModel(p.id)
    }
}
impl Key<'_> {
    fn matches(self, id: Id, slug: &str, is_role: bool) -> bool {
        match self {
            Self::Id(i) => i == id,
            Self::Slug(s) => s == slug,
            Self::RoleModel(i) => is_role && i == id,
            Self::PermissionModel(i) => !is_role && i == id,
        }
    }
}
#[derive(Clone, Copy, Debug)]
pub enum Target {
    User(Id),
    Role(Id),
}
#[derive(Clone, Copy, Debug)]
pub enum Member {
    User(Id),
    Permission(Id),
}
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Changes {
    pub attached: Vec<Id>,
    pub detached: Vec<Id>,
    pub updated: Vec<Id>,
}

// Preserve attachment order and duplicate rows, as in the three PHP pivots.
#[derive(Default)]
struct Pivot(Vec<(Id, Id)>);
impl Pivot {
    fn ids(&self, left: Id, reverse: bool) -> Vec<Id> {
        self.0
            .iter()
            .filter_map(|&(a, b)| {
                let (x, y) = if reverse { (b, a) } else { (a, b) };
                (x == left).then_some(y)
            })
            .collect()
    }
    fn detach(&mut self, left: Id, reverse: bool, ids: &[Id]) -> usize {
        let before = self.0.len();
        self.0.retain(|&(a, b)| {
            let (x, y) = if reverse { (b, a) } else { (a, b) };
            x != left || !ids.contains(&y)
        });
        before - self.0.len()
    }
    fn sync(&mut self, left: Id, reverse: bool, wanted: &[Id], detaching: bool) -> Changes {
        let mut changes = Changes::default();
        let existing = self.ids(left, reverse);
        if detaching {
            changes.detached = existing
                .iter()
                .copied()
                .filter(|id| !wanted.contains(id))
                .collect();
            self.detach(left, reverse, &changes.detached);
        }
        for &id in wanted {
            if !existing.contains(&id) && !changes.attached.contains(&id) {
                self.0.push(if reverse { (id, left) } else { (left, id) });
                changes.attached.push(id);
            }
        }
        changes
    }
}
#[derive(Default)]
pub struct Acl {
    roles: Vec<Role>,
    permissions: Vec<Permission>,
    next_role: Id,
    next_permission: Id,
    user_roles: Pivot,
    role_permissions: Pivot,
    user_permissions: Pivot,
    cache: PolicyCache,
}
impl Acl {
    pub fn role<'a>(&self, key: impl Into<Key<'a>>) -> Result<&Role, Error> {
        let k = key.into();
        self.roles
            .iter()
            .find(|r| k.matches(r.id, &r.slug, true))
            .ok_or(Error::UnknownRole)
    }
    pub fn permission<'a>(&self, key: impl Into<Key<'a>>) -> Result<&Permission, Error> {
        let k = key.into();
        self.permissions
            .iter()
            .find(|p| k.matches(p.id, &p.slug, false))
            .ok_or(Error::UnknownPermission)
    }
    pub fn create_role(
        &mut self,
        name: &str,
        slug: &str,
        description: Option<String>,
        system: bool,
    ) -> Result<Id, Error> {
        if slug.trim().is_empty() {
            return Err(Error::InvalidSlug);
        }
        if self.role(slug).is_ok() {
            return Err(Error::DuplicateSlug);
        }
        self.next_role += 1;
        self.roles.push(Role {
            id: self.next_role,
            name: name.into(),
            slug: slug.into(),
            description,
            system,
        });
        self.refresh();
        Ok(self.next_role)
    }
    pub fn create_permission(
        &mut self,
        name: &str,
        slug: &str,
        resource: &str,
        system: bool,
    ) -> Result<Id, Error> {
        if slug.trim().is_empty() {
            return Err(Error::InvalidSlug);
        }
        if self.permission(slug).is_ok() {
            return Err(Error::DuplicateSlug);
        }
        self.next_permission += 1;
        self.permissions.push(Permission {
            id: self.next_permission,
            name: name.into(),
            slug: slug.into(),
            resource: resource.into(),
            system,
        });
        self.refresh();
        Ok(self.next_permission)
    }
    pub fn create_resource(&mut self, resource: &str, system: bool) -> Result<Vec<Id>, Error> {
        if !resource.is_ascii() {
            return Err(Error::UnsupportedResource);
        }
        let mut start = true;
        let group: String = resource
            .chars()
            .map(|c| {
                let out = if start {
                    c.to_ascii_uppercase()
                } else {
                    c.to_ascii_lowercase()
                };
                start = !c.is_ascii_alphanumeric();
                out
            })
            .collect();
        let raw = group.to_ascii_lowercase().replace('@', "-at-");
        let slug = raw
            .split(|c: char| c.is_ascii_whitespace() || matches!(c, '-' | '_'))
            .map(|s| {
                s.chars()
                    .filter(char::is_ascii_alphanumeric)
                    .collect::<String>()
            })
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("-");
        if slug.is_empty() {
            return Err(Error::InvalidSlug);
        }
        let mut ids = vec![];
        for (action, label) in [
            ("viewAny", "View Any"),
            ("view", "View"),
            ("create", "Create"),
            ("update", "Update"),
            ("delete", "Delete"),
        ] {
            match self.create_permission(
                &format!("{label} {group}"),
                &format!("{action}-{slug}"),
                &group,
                system,
            ) {
                Ok(id) => ids.push(id),
                Err(Error::DuplicateSlug) => (),
                Err(e) => return Err(e),
            }
        }
        Ok(ids)
    }
    /// Replace an existing row, retaining its pivot relationships.
    pub fn save_permission(&mut self, row: Permission) -> Result<(), Error> {
        self.permission(row.id)?;
        if row.slug.trim().is_empty() {
            return Err(Error::InvalidSlug);
        }
        if self
            .permissions
            .iter()
            .any(|p| p.id != row.id && p.slug == row.slug)
        {
            return Err(Error::DuplicateSlug);
        }
        let id = row.id;
        *self
            .permissions
            .iter_mut()
            .find(|p| p.id == id)
            .ok_or(Error::UnknownPermission)? = row;
        self.refresh();
        Ok(())
    }
    pub fn save_role(&mut self, row: Role) -> Result<(), Error> {
        if row.slug.trim().is_empty() {
            return Err(Error::InvalidSlug);
        }
        if self
            .roles
            .iter()
            .any(|r| r.id != row.id && r.slug == row.slug)
        {
            return Err(Error::DuplicateSlug);
        }
        let id = row.id;
        *self
            .roles
            .iter_mut()
            .find(|r| r.id == id)
            .ok_or(Error::UnknownRole)? = row;
        self.refresh();
        Ok(())
    }
    pub fn delete_permission(&mut self, id: Id) -> Result<(), Error> {
        self.permission(id)?;
        self.permissions.retain(|p| p.id != id);
        self.role_permissions.0.retain(|&(_, p)| p != id);
        self.user_permissions.0.retain(|&(_, p)| p != id);
        self.refresh();
        Ok(())
    }
    pub fn delete_role(&mut self, id: Id) -> Result<(), Error> {
        self.role(id)?;
        self.roles.retain(|r| r.id != id);
        self.user_roles.0.retain(|&(_, r)| r != id);
        self.role_permissions.0.retain(|&(r, _)| r != id);
        self.refresh();
        Ok(())
    }
    fn membership(&mut self, m: Member) -> Result<(&mut Pivot, Id, bool), Error> {
        match m {
            Member::User(u) => Ok((&mut self.user_roles, u, false)),
            Member::Permission(p) => {
                self.permission(p)?;
                Ok((&mut self.role_permissions, p, true))
            }
        }
    }
    pub fn attach_role<'a>(&mut self, m: Member, key: impl Into<Key<'a>>) -> Result<(), Error> {
        let id = self.role(key)?.id;
        let (pivot, left, reverse) = self.membership(m)?;
        pivot.0.push(if reverse { (id, left) } else { (left, id) });
        Ok(())
    }
    pub fn revoke_role<'a>(&mut self, m: Member, key: impl Into<Key<'a>>) -> Result<usize, Error> {
        let id = self.role(key)?.id;
        let (pivot, left, reverse) = self.membership(m)?;
        Ok(pivot.detach(left, reverse, &[id]))
    }
    pub fn revoke_roles_by_slug(&mut self, m: Member, slugs: &[&str]) -> Result<usize, Error> {
        let ids: Vec<_> = slugs
            .iter()
            .filter_map(|s| self.role(*s).ok().map(|r| r.id))
            .collect();
        let (pivot, left, reverse) = self.membership(m)?;
        Ok(pivot.detach(left, reverse, &ids))
    }
    pub fn sync_roles(&mut self, m: Member, ids: &[Id], detaching: bool) -> Result<Changes, Error> {
        for &id in ids {
            self.role(id)?;
        }
        let (pivot, left, reverse) = self.membership(m)?;
        Ok(pivot.sync(left, reverse, ids, detaching))
    }
    pub fn revoke_all_roles(&mut self, m: Member) -> Result<usize, Error> {
        Ok(self.sync_roles(m, &[], true)?.detached.len())
    }
    pub fn roles_of(&self, m: Member) -> Vec<&str> {
        let ids = match m {
            Member::User(u) => self.user_roles.ids(u, false),
            Member::Permission(p) => self.role_permissions.ids(p, true),
        };
        ids.into_iter()
            .filter_map(|id| self.role(id).ok().map(|r| r.slug.as_str()))
            .collect()
    }
    pub fn has_role<'a>(&self, m: Member, key: impl Into<Key<'a>>) -> bool {
        self.role(key)
            .is_ok_and(|r| self.roles_of(m).contains(&r.slug.as_str()))
    }
    pub fn having_roles(&self, users: &[Id], keys: &[Key<'_>]) -> Vec<Id> {
        users
            .iter()
            .copied()
            .filter(|&u| keys.iter().any(|&k| self.has_role(Member::User(u), k)))
            .collect()
    }
    fn grants(&mut self, target: Target) -> Result<(&mut Pivot, Id), Error> {
        match target {
            Target::User(u) => Ok((&mut self.user_permissions, u)),
            Target::Role(r) => {
                self.role(r)?;
                Ok((&mut self.role_permissions, r))
            }
        }
    }
    pub fn grant<'a>(&mut self, target: Target, key: impl Into<Key<'a>>) -> Result<(), Error> {
        let p = self.permission(key)?.id;
        let (pivot, id) = self.grants(target)?;
        pivot.0.push((id, p));
        Ok(())
    }
    pub fn revoke<'a>(&mut self, target: Target, key: impl Into<Key<'a>>) -> Result<usize, Error> {
        let p = self.permission(key)?.id;
        let (pivot, id) = self.grants(target)?;
        Ok(pivot.detach(id, false, &[p]))
    }
    pub fn sync_permissions(
        &mut self,
        target: Target,
        ids: &[Id],
        detaching: bool,
    ) -> Result<Changes, Error> {
        for &id in ids {
            self.permission(id)?;
        }
        let (pivot, id) = self.grants(target)?;
        Ok(pivot.sync(id, false, ids, detaching))
    }
    pub fn revoke_all_permissions(&mut self, target: Target) -> Result<usize, Error> {
        Ok(self.sync_permissions(target, &[], true)?.detached.len())
    }
    pub fn select(&self, filter: Filter<'_>) -> Vec<Id> {
        self.permissions
            .iter()
            .filter(|p| match filter {
                Filter::Slugs(s) => s.contains(&p.slug.as_str()),
                Filter::Resources(r) => r.contains(&p.resource.as_str()),
            })
            .map(|p| p.id)
            .collect()
    }
    pub fn grant_by(&mut self, target: Target, filter: Filter<'_>) -> Result<(), Error> {
        for p in self.select(filter) {
            self.grant(target, p)?;
        }
        Ok(())
    }
    pub fn revoke_by(&mut self, target: Target, filter: Filter<'_>) -> Result<usize, Error> {
        let ids = self.select(filter);
        let (pivot, id) = self.grants(target)?;
        Ok(pivot.detach(id, false, &ids))
    }
    pub fn permissions_of(&self, target: Target) -> Vec<&str> {
        let ids = match target {
            Target::User(u) => self.user_permissions.ids(u, false),
            Target::Role(r) => self.role_permissions.ids(r, false),
        };
        ids.into_iter()
            .filter_map(|id| self.permission(id).ok().map(|p| p.slug.as_str()))
            .collect()
    }
    pub fn inherited(&self, user: Id) -> Vec<&str> {
        self.user_roles
            .ids(user, false)
            .into_iter()
            .flat_map(|id| self.permissions_of(Target::Role(id)))
            .collect()
    }
    pub fn combined(&self, user: Id) -> Vec<&str> {
        let mut seen = BTreeSet::new();
        self.permissions_of(Target::User(user))
            .into_iter()
            .chain(self.inherited(user))
            .filter(|s| seen.insert(*s))
            .collect()
    }
}
#[derive(Clone, Copy)]
pub enum Filter<'a> {
    Slugs(&'a [&'a str]),
    Resources(&'a [&'a str]),
}

pub const SQLITE_UP: &str = include_str!("../migrations/up.sql");
pub const SQLITE_DOWN: &str = include_str!("../migrations/down.sql");
/// Bind one JSON array of mixed integer role IDs and string slugs.
pub const SQLITE_HAVING_ROLES: &str = include_str!("../queries/having_roles.sql");
/// Bind one user ID. Results are permission slugs, not evaluated gate decisions.
pub const SQLITE_COMBINED: &str = include_str!("../queries/combined.sql");

#[cfg(feature = "framework")]
pub mod framework;
