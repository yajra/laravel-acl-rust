use super::{Acl, Id, Member, Permission, Target};

pub(crate) struct PolicyCache {
    enabled: bool,
    key: String,
    rows: Vec<Permission>,
}
impl Default for PolicyCache {
    fn default() -> Self {
        Self {
            enabled: true,
            key: "permissions.policies".into(),
            rows: vec![],
        }
    }
}

impl Acl {
    pub fn configure_cache(&mut self, enabled: bool, key: impl Into<String>) {
        self.cache.enabled = enabled;
        self.cache.key = key.into();
        self.refresh();
    }
    pub(super) fn refresh(&mut self) {
        if self.cache.enabled {
            self.cache.rows.clone_from(&self.permissions)
        } else {
            self.cache.rows.clear()
        }
    }
    pub fn cached(&self, key: &str) -> Option<&[Permission]> {
        (self.cache.enabled && self.cache.key == key).then_some(&self.cache.rows)
    }
    /// Gate registration uses permission metadata only. Grants are always read live.
    pub fn allows(&self, user: Option<Id>, ability: &str) -> bool {
        self.allows_with(user, ability, |_, _| false)
    }
    pub fn allows_with(
        &self,
        user: Option<Id>,
        ability: &str,
        policy: impl FnOnce(Id, &str) -> bool,
    ) -> bool {
        let Some(u) = user else { return false };
        let rows = self.cached(&self.cache.key).unwrap_or(&self.permissions);
        let Some(p) = rows.iter().rev().find(|p| {
            if p.slug.contains('@') {
                p.name == ability
            } else {
                p.slug == ability
            }
        }) else {
            return false;
        };
        if p.slug.contains('@') {
            policy(u, &p.slug)
        } else {
            self.combined(u).contains(&ability)
        }
    }
    /// Scalar checks ignore duplicate grants. Array checks retain PHP's count semantics.
    pub fn role_can_slug(&self, role: Id, slug: &str) -> bool {
        self.permissions_of(Target::Role(role)).contains(&slug)
    }
    pub fn role_can_at_least(&self, role: Id, any: &[&str]) -> bool {
        self.permissions_of(Target::Role(role))
            .iter()
            .any(|slug| any.contains(slug))
    }
    pub fn role_can(&self, role: Id, all: &[&str]) -> bool {
        let grants = self.permissions_of(Target::Role(role));
        self.role(role).is_ok()
            && all.iter().all(|s| grants.contains(s))
            && grants.iter().filter(|s| all.contains(s)).count() == all.len()
    }
    pub fn can_at_least(&self, user: Option<Id>, abilities: &[&str]) -> bool {
        let grants = match user {
            Some(u) => self.inherited(u),
            None => match self.role("guest") {
                Ok(r) => self.permissions_of(Target::Role(r.id)),
                Err(_) => return false,
            },
        };
        abilities.iter().any(|s| grants.contains(s))
    }
    pub fn can_access(&self, user: Id, keys: &[&str]) -> bool {
        self.can_at_least(Some(user), keys)
            || keys.iter().any(|&s| self.has_role(Member::User(user), s))
    }
    pub fn role_directive(&self, user: Option<Id>, role: &str) -> bool {
        user.map_or(role == "guest", |u| self.has_role(Member::User(u), role))
    }
    pub fn roles_directive(&self, user: Option<Id>, roles: &[&str]) -> bool {
        user.is_some_and(|u| roles.iter().any(|&s| self.has_role(Member::User(u), s)))
    }
    pub fn authorize(&self, user: Option<Id>, rule: Rule<'_>, ajax: bool) -> Result<(), Denial> {
        let allowed = user.is_some()
            && match rule {
                Rule::Role(s) => {
                    self.roles_directive(user, &s.split([',', '|']).collect::<Vec<_>>())
                }
                Rule::Roles(s) => self.roles_directive(user, s),
                Rule::Permission(s) => self.allows(user, s),
                Rule::CanAtLeast(s) => self.can_at_least(user, &s.split(',').collect::<Vec<_>>()),
                Rule::Any(s) => self.can_at_least(user, s),
            };
        if allowed {
            return Ok(());
        }
        if matches!(rule, Rule::CanAtLeast(_) | Rule::Any(_)) {
            Err(Denial {
                status: 403,
                message: "You are not allowed to view this content!",
                json: None,
            })
        } else {
            const AJAX: &str = r#"{"error":{"status_code":401,"code":"INSUFFICIENT_PERMISSIONS","description":"You are not authorized to access this resource."}}"#;
            Err(Denial {
                status: 401,
                message: "You are not authorized to access this resource.",
                json: ajax.then_some(AJAX),
            })
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule<'a> {
    Role(&'a str),
    Roles(&'a [&'a str]),
    Permission(&'a str),
    CanAtLeast(&'a str),
    Any(&'a [&'a str]),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Denial {
    pub status: u16,
    pub message: &'static str,
    pub json: Option<&'static str>,
}

/// PHP compares getKeyName() (usually "id") strictly to the relation value.
/// Pass None for non-string relation values.
pub fn owns(key_name: &str, relation: Option<&str>) -> bool {
    Some(key_name) == relation
}
pub fn owns_by_id(user: Id, owner: Option<Id>) -> bool {
    Some(user) == owner
}

/// Controller middleware uses dotted abilities, unlike create_resource.
pub fn resource_ability(resource: &str, method: &str, custom: &[(&str, &str)]) -> Option<String> {
    let ability = custom
        .iter()
        .rev()
        .find(|(m, _)| *m == method)
        .map(|(_, a)| *a)
        .or(match method {
            "index" => Some("viewAny"),
            "create" | "store" => Some("create"),
            "show" => Some("view"),
            "edit" | "update" => Some("update"),
            "destroy" => Some("delete"),
            _ => None,
        })?;
    Some(format!("{resource}.{ability}"))
}
