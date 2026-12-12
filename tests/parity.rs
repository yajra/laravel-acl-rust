use laravel_acl::*;
const ADMIN: Id = 1;
const USER: Id = 2;

fn seeded() -> Acl {
    let mut a = Acl::default();
    let ids = a.create_resource("article", true).unwrap();
    let admin = a
        .create_role("Admin", "admin", Some("admin role.".into()), true)
        .unwrap();
    a.sync_permissions(Target::Role(admin), &ids, true).unwrap();
    a.create_role("Registered", "registered", None, true)
        .unwrap();
    a.attach_role(Member::User(ADMIN), "admin").unwrap();
    a.attach_role(Member::User(USER), "registered").unwrap();
    a
}

#[test]
fn posts_twice_and_partial_collision() {
    let mut a = seeded();
    let ids = a.create_resource("Posts", false).unwrap();
    assert_eq!(
        ids.iter()
            .map(|&i| a.permission(i).unwrap().slug.as_str())
            .collect::<Vec<_>>(),
        [
            "viewAny-posts",
            "view-posts",
            "create-posts",
            "update-posts",
            "delete-posts"
        ]
    );
    let first = a.permission(ids[0]).unwrap();
    assert_eq!(first.name, "View Any Posts");
    assert!(!first.system);
    assert!(a.create_resource("Posts", true).unwrap().is_empty());
    assert!(!a.permission(ids[0]).unwrap().system);
    a.delete_permission(ids[1]).unwrap();
    assert_eq!(a.create_resource("POSTS", true).unwrap().len(), 1);
    assert!(a.permission("view-posts").unwrap().system);
    assert_eq!(a.create_resource("!!!", false), Err(Error::InvalidSlug));
    assert_eq!(
        a.create_resource("Café", false),
        Err(Error::UnsupportedResource)
    );
}

#[test]
fn direct_revoke_does_not_remove_inherited() {
    let mut a = seeded();
    let u = Target::User(USER);
    a.grant(u, "create-article").unwrap();
    assert!(a.allows(Some(USER), "create-article"));
    assert!(!a.can_at_least(Some(USER), &["create-article"]));
    a.attach_role(Member::User(USER), "admin").unwrap();
    assert_eq!(a.combined(USER).len(), 5);
    assert_eq!(a.combined(USER)[0], "create-article");
    assert_eq!(a.revoke(u, "create-article"), Ok(1));
    assert!(a.allows(Some(USER), "create-article"));
    a.revoke_role(Member::User(USER), "admin").unwrap();
    assert!(!a.allows(Some(USER), "create-article"));
}

#[test]
fn combined_five_ten_ten() {
    let mut a = seeded();
    let m = a.create_role("Manager", "manager", None, false).unwrap();
    let s = a.create_role("Support", "support", None, false).unwrap();
    a.create_resource("Users", false).unwrap();
    a.create_resource("Posts", false).unwrap();
    for r in [m, s] {
        a.grant_by(Target::Role(r), Filter::Resources(&["Users"]))
            .unwrap();
    }
    a.attach_role(Member::User(USER), m).unwrap();
    assert_eq!(a.combined(USER).len(), 5);
    let posts = Filter::Resources(&["Posts"]);
    a.grant_by(Target::User(USER), posts).unwrap();
    assert_eq!(a.combined(USER).len(), 10);
    a.attach_role(Member::User(USER), s).unwrap();
    assert_eq!(a.combined(USER).len(), 10);
    assert_eq!(a.inherited(USER).len(), 10);
    assert_eq!(a.revoke_by(Target::User(USER), posts), Ok(5));
    assert_eq!(a.combined(USER).len(), 5);
}

#[test]
fn inverse_membership_and_sync() {
    let mut a = seeded();
    let p = a.permission("view-article").unwrap().id;
    let member = Member::Permission(p);
    let r = a.role("registered").unwrap().id;
    assert!(a.has_role(member, "admin"));
    let c = a.sync_roles(member, &[r, r], false).unwrap();
    assert_eq!(c.attached, [r]);
    assert!(c.detached.is_empty());
    assert!(a.allows(Some(USER), "view-article"));
    assert_eq!(a.sync_roles(member, &[999], true), Err(Error::UnknownRole));
    assert_eq!(a.roles_of(member), ["admin", "registered"]);
    assert_eq!(a.revoke_roles_by_slug(member, &["admin", "missing"]), Ok(1));
    assert!(!a.allows(Some(ADMIN), "view-article"));
    assert_eq!(a.revoke_all_roles(member), Ok(1));
    assert!(!a.allows(Some(USER), "view-article"));
}

#[test]
fn sync_and_duplicate_detach() {
    let mut a = seeded();
    let u = Target::User(USER);
    a.grant_by(u, Filter::Slugs(&["view-article", "unknown"]))
        .unwrap();
    a.grant(u, "view-article").unwrap();
    assert_eq!(a.revoke(u, "view-article"), Ok(2));
    assert_eq!(a.revoke(u, "unknown"), Err(Error::UnknownPermission));
    assert_eq!(a.grant(u, "missing"), Err(Error::UnknownPermission));
    assert_eq!(
        a.sync_permissions(u, &[1, 2], true).unwrap().attached,
        [1, 2]
    );
    assert_eq!(
        a.sync_permissions(u, &[3, 999], true),
        Err(Error::UnknownPermission)
    );
    assert_eq!(
        a.sync_permissions(u, &[2, 3], true).unwrap(),
        Changes {
            attached: vec![3],
            detached: vec![1],
            updated: vec![]
        }
    );
    assert_eq!(a.revoke_all_permissions(u), Ok(2));
}

enum Access {
    Admin,
    Create,
}
impl From<Access> for Key<'static> {
    fn from(a: Access) -> Self {
        Key::Slug(match a {
            Access::Admin => "admin",
            Access::Create => "create-article",
        })
    }
}
#[test]
fn enum_model_slug_and_id_scopes() {
    let mut a = seeded();
    let users = [USER, ADMIN, 3];
    let r = a.role("registered").unwrap();
    assert_eq!(
        a.having_roles(&users, &[r.into(), Access::Admin.into()]),
        [USER, ADMIN]
    );
    assert_eq!(
        a.having_roles(&users, &[r.id.into(), "missing".into()]),
        [USER]
    );
    assert!(a.having_roles(&users, &[]).is_empty());
    a.grant(Target::User(3), Access::Create).unwrap();
    assert!(a.allows(Some(3), "create-article"));
    a.revoke(Target::User(3), Access::Create).unwrap();
    a.attach_role(Member::User(3), Access::Admin).unwrap();
    assert!(a.has_role(Member::User(3), Access::Admin));
    assert_eq!(a.revoke_role(Member::User(3), Access::Admin), Ok(1));
    assert_eq!(
        a.attach_role(Member::User(3), "unknown"),
        Err(Error::UnknownRole)
    );
}

#[test]
fn role_all_any_and_access() {
    let a = seeded();
    let r = a.role("admin").unwrap().id;
    assert!(a.role_can(r, &["create-article", "update-article"]));
    assert!(!a.role_can(r, &["create-article", "unknown"]));
    assert!(a.can_access(ADMIN, &["unknown", "admin"]));
    assert!(a.can_access(ADMIN, &["unknown", "view-article"]));
    assert!(!a.can_access(USER, &["admin"]));
    assert!(!a.can_at_least(Some(ADMIN), &[]));
}
#[test]
fn guests_templates_and_middleware() {
    let mut a = seeded();
    assert!(a.role_directive(None, "guest"));
    assert!(!a.roles_directive(None, &["guest"]));
    assert!(a.roles_directive(Some(USER), &["admin", "registered"]));
    assert!(!a.can_at_least(None, &["view-article"]));
    let guest = a.create_role("Guest", "guest", None, false).unwrap();
    a.grant(Target::Role(guest), "view-article").unwrap();
    assert!(a.can_at_least(None, &["view-article"]));
    assert!(!a.allows(None, "view-article"));
    assert_eq!(
        a.authorize(None, Rule::Any(&["view-article"]), true)
            .unwrap_err(),
        Denial {
            status: 403,
            message: "You are not allowed to view this content!",
            json: None
        }
    );
    assert_eq!(
        a.authorize(None, Rule::Role("guest"), false)
            .unwrap_err()
            .status,
        401
    );
}
#[test]
fn middleware_status_shape_and_delimiters() {
    let a = seeded();
    for rule in [Rule::Role("admin"), Rule::Permission("create-article")] {
        for user in [None, Some(USER)] {
            let d = a.authorize(user, rule, false).unwrap_err();
            assert_eq!(d.status, 401);
            assert_eq!(d.message, "You are not authorized to access this resource.");
            assert!(d.json.is_none());
            let ajax = a.authorize(user, rule, true).unwrap_err();
            assert_eq!(ajax.status, 401);
            assert_eq!(
                ajax.json,
                Some(
                    r#"{"error":{"status_code":401,"code":"INSUFFICIENT_PERMISSIONS","description":"You are not authorized to access this resource."}}"#
                )
            );
        }
        assert!(a.authorize(Some(ADMIN), rule, false).is_ok());
    }
    for rule in [
        Rule::Role("other|admin"),
        Rule::Role("other,admin"),
        Rule::Roles(&["admin"]),
        Rule::CanAtLeast("create-article,unknown"),
    ] {
        assert!(a.authorize(Some(ADMIN), rule, false).is_ok());
    }
    assert_eq!(
        a.authorize(
            Some(ADMIN),
            Rule::CanAtLeast("missing|create-article"),
            true
        )
        .unwrap_err()
        .status,
        403
    );
    assert!(
        a.authorize(Some(ADMIN), Rule::Role("other, admin"), false)
            .is_err()
    );
}

#[test]
fn cache_invalidation_and_disabled_gate() {
    let mut a = seeded();
    let key = "permissions.policies";
    assert_eq!(a.cached(key).unwrap().len(), 5);
    a.create_resource("Posts", false).unwrap();
    assert_eq!(a.cached(key).unwrap().len(), 10);
    let id = a.permission("view-article").unwrap().id;
    a.delete_permission(id).unwrap();
    assert_eq!(a.cached(key).unwrap().len(), 9);
    assert!(!a.allows(Some(ADMIN), "view-article"));
    a.configure_cache(true, "custom");
    assert!(a.cached(key).is_none());
    assert_eq!(a.cached("custom").unwrap().len(), 9);
    a.configure_cache(false, "custom");
    assert!(a.cached("custom").is_none());
    assert!(a.allows(Some(ADMIN), "update-article"));
    a.delete_role(a.role("admin").unwrap().id).unwrap();
    assert!(!a.allows(Some(ADMIN), "update-article"));
}
#[test]
fn dotted_resources_and_explicit_policy_dispatch() {
    let mut a = seeded();
    for (method, ability) in [
        ("index", "viewAny"),
        ("create", "create"),
        ("store", "create"),
        ("edit", "update"),
        ("update", "update"),
        ("destroy", "delete"),
        ("show", "view"),
    ] {
        let key = resource_ability("article", method, &[]).unwrap();
        assert_eq!(key, format!("article.{ability}"));
        assert!(!a.allows(Some(ADMIN), &key));
    }
    assert_eq!(
        resource_ability("article", "edit", &[("edit", "manage")]).unwrap(),
        "article.manage"
    );
    assert_eq!(resource_ability("article", "publish", &[]), None);
    a.create_permission("article.view", "Policy@view", "Article", false)
        .unwrap();
    assert!(!a.allows(Some(ADMIN), "article.view"));
    assert!(a.allows_with(Some(ADMIN), "article.view", |u, s| u == ADMIN
        && s == "Policy@view"));
    assert!(!a.allows_with(None, "article.view", |_, _| true));
}
#[test]
fn ownership_is_explicit() {
    assert!(!owns("id", None));
    assert!(!owns("id", Some("1")));
    assert!(owns("id", Some("id")));
    assert!(owns_by_id(ADMIN, Some(ADMIN)));
    assert!(!owns_by_id(ADMIN, Some(USER)));
}

#[test]
fn save_refreshes_gate_and_rejects_mismatched_models() {
    let mut a = seeded();
    let mut p = a.permission(1).unwrap().clone();
    let mut r = a.role(1).unwrap().clone();
    assert_eq!(
        a.grant(Target::User(USER), &r),
        Err(Error::UnknownPermission)
    );
    assert_eq!(
        a.attach_role(Member::User(USER), &p),
        Err(Error::UnknownRole)
    );
    p.slug = "view-article".into();
    assert_eq!(a.save_permission(p.clone()), Err(Error::DuplicateSlug));
    assert!(a.allows(Some(ADMIN), "viewAny-article"));
    p.slug = "list-article".into();
    a.save_permission(p).unwrap();
    assert!(!a.allows(Some(ADMIN), "viewAny-article"));
    assert!(a.allows(Some(ADMIN), "list-article"));
    r.slug = "editor".into();
    a.save_role(r).unwrap();
    assert!(!a.role_directive(Some(ADMIN), "admin"));
    assert!(a.role_directive(Some(ADMIN), "editor"));
}
