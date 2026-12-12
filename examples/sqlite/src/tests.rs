use super::*;
fn create() -> Application {
    configure().create()
}

#[laravel::test(app=create)]
async fn guest_and_editor(app: Application) -> laravel::Result<()> {
    let acl = app.resolve::<DatabaseAcl>().await;
    let (user, _) = seed(&acl).await?;
    app.get("/role").await.assert_status(401);
    app.get("/role").acting_as(&user).await.assert_ok();
    app.get("/posts")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Editor");
    Ok(())
}

const CREATE: &str = "create-posts";

#[laravel::test(app=create)]
async fn measured_transitions(app: Application) -> laravel::Result<()> {
    let acl = app.resolve::<DatabaseAcl>().await;
    let (user, role) = seed(&acl).await?;
    let direct = Target::User(7);
    let inherited = Target::Role(role);
    assert!(!acl.grant_by_slug(direct, "missing").await?);
    assert!(acl.grant(direct, "missing").await.is_err());
    for (step, (gate, any, users, roles, count)) in [
        (false, false, 0, 0, 0),
        (true, false, 1, 0, 1),
        (true, true, 1, 1, 1),
        (true, true, 0, 1, 1),
        (false, false, 0, 0, 0),
    ]
    .into_iter()
    .enumerate()
    {
        match step {
            1 => acl.grant(direct, CREATE).await?,
            2 => acl.grant(inherited, CREATE).await?,
            3 => assert_eq!(acl.revoke(direct, CREATE).await?, 1),
            4 => assert_eq!(acl.revoke(inherited, CREATE).await?, 1),
            _ => {}
        }
        let state = acl.snapshot(Some(7)).await?;
        assert_eq!(user.can(PostPolicy::create, &state).await?, gate);
        assert_eq!(acl.allows(Some(7), CREATE).await?, gate);
        assert_eq!(state.can_at_least(Some(7), &[CREATE]), any);
        assert_eq!(state.combined(7).len(), count);
        assert_eq!(
            db::query!("SELECT COUNT(*) FROM permission_user")
                .scalar::<i64>()
                .await?,
            Some(users)
        );
        assert_eq!(
            db::query!("SELECT COUNT(*) FROM permission_role")
                .scalar::<i64>()
                .await?,
            Some(roles)
        );
        app.get("/permission")
            .acting_as(&user)
            .await
            .assert_status(if gate { 200 } else { 401 });
        app.get("/any")
            .acting_as(&user)
            .await
            .assert_status(if any { 200 } else { 403 });
        let html = app.get("/posts").acting_as(&user).await;
        html.assert_ok().assert_see_html("<span>Editor</span>");
        assert_eq!(html.text().contains("Role grant"), any);
        assert_eq!(html.text().contains("<button>Create</button>"), gate);
    }
    Ok(())
}

#[laravel::test(app=create)]
async fn duplicates_and_transaction_rollback(app: Application) -> laravel::Result<()> {
    let acl = app.resolve::<DatabaseAcl>().await;
    let (_, role) = seed(&acl).await?;
    let target = Target::User(7);
    for _ in 0..2 {
        acl.grant(target, CREATE).await?;
        acl.grant(Target::Role(role), CREATE).await?;
    }
    let state = acl.snapshot(Some(7)).await?;
    assert_eq!(state.permissions_of(target), [CREATE, CREATE]);
    assert_eq!(state.combined(7), [CREATE]);
    assert!(state.role_can_slug(role, CREATE));
    assert!(!state.role_can(role, &[CREATE]));
    assert!(state.role_can(role, &[]));
    assert!(!state.role_can_at_least(role, &[]));
    assert_eq!(acl.revoke(target, CREATE).await?, 2);
    let id = state.permission(CREATE).unwrap().id;
    assert_eq!(
        acl.sync_permissions(target, &[id, id], true)
            .await?
            .attached,
        [id]
    );
    assert!(
        acl.sync_permissions(target, &[id + 1, 99999], true)
            .await
            .is_err()
    );
    assert_eq!(
        acl.snapshot(Some(7)).await?.permissions_of(target),
        [CREATE]
    );
    assert_eq!(acl.sync_roles(7, &[], true).await?.detached, [role]);
    assert!(acl.allows(Some(7), CREATE).await?);
    acl.sync_permissions(target, &[], true).await?;
    assert!(!acl.allows(Some(7), CREATE).await?);
    acl.sync_roles(7, &[role], false).await?;
    assert!(acl.allows(Some(7), CREATE).await?);
    assert_eq!(acl.revoke_role(7, "editor").await?, 1);
    assert!(!acl.allows(Some(7), CREATE).await?);
    Ok(())
}

#[laravel::test(app=create)]
async fn guests_and_exact_ajax(app: Application) -> laravel::Result<()> {
    let acl = app.resolve::<DatabaseAcl>().await;
    seed(&acl).await?;
    let guest = acl.create_role("Guest", "guest").await?;
    let state = acl.snapshot(None).await?;
    assert!(state.role_directive(None, "guest"));
    assert!(!state.roles_directive(None, &["guest"]));
    assert!(!state.can_at_least(None, &[CREATE]));
    acl.grant(Target::Role(guest), CREATE).await?;
    assert!(acl.snapshot(None).await?.can_at_least(None, &[CREATE]));
    for path in ["/role", "/permission"] {
        let response = app
            .get(path)
            .header("X-Requested-With", "XMLHttpRequest")
            .await;
        response
            .assert_status(401)
            .assert_header("content-type", "application/json");
        assert_eq!(
            response.text(),
            r#"{"error":{"status_code":401,"code":"INSUFFICIENT_PERMISSIONS","description":"You are not authorized to access this resource."}}"#
        );
    }
    let denied = app
        .get("/any")
        .header("X-Requested-With", "XMLHttpRequest")
        .await;
    denied.assert_status(403);
    assert_eq!(denied.text(), "You are not allowed to view this content!");
    app.get("/posts")
        .await
        .assert_ok()
        .assert_see("Role grant")
        .assert_dont_see("Create");
    Ok(())
}

#[laravel::test(app=create)]
async fn database_scopes_and_cascades(app: Application) -> laravel::Result<()> {
    let acl = app.resolve::<DatabaseAcl>().await;
    let (_, role) = seed(&acl).await?;
    acl.attach_role(7, "editor").await?;
    acl.grant(Target::Role(role), CREATE).await?;
    acl.grant(Target::User(7), "delete-posts").await?;
    let connection = db::default_connection()?;
    let users = connection
        .query(laravel_acl::SQLITE_HAVING_ROLES)
        .bind(r#"["editor",99]"#)
        .select()
        .await?;
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].try_get::<i64>("id")?, 7);
    let rows = connection
        .query(laravel_acl::SQLITE_COMBINED)
        .bind(7_i64)
        .select()
        .await?;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].try_get::<String>("slug")?, "delete-posts");
    assert_eq!(rows[1].try_get::<String>("slug")?, CREATE);
    db::query!("DELETE FROM roles WHERE slug='editor'")
        .delete()
        .await?;
    assert!(!acl.allows(Some(7), CREATE).await?);
    assert!(acl.allows(Some(7), "delete-posts").await?);
    db::query!("DELETE FROM users WHERE id=7").delete().await?;
    assert!(!acl.allows(Some(7), "delete-posts").await?);
    Ok(())
}
