use laravel_acl::{Acl, Error, Member, Target};
fn main() -> Result<(), Error> {
    let mut acl = Acl::default();
    let posts = acl.create_resource("Posts", false)?;
    assert_eq!(posts.len(), 5);
    assert!(acl.create_resource("Posts", false)?.is_empty());
    let editor = acl.create_role("Editor", "editor", None, false)?;
    acl.attach_role(Member::User(7), editor)?;
    acl.grant(Target::Role(editor), "update-posts")?;
    acl.grant(Target::User(7), "update-posts")?;
    acl.revoke(Target::User(7), "update-posts")?;
    assert!(acl.allows(Some(7), "update-posts"));
    acl.revoke(Target::Role(editor), "update-posts")?;
    assert!(!acl.allows(Some(7), "update-posts"));
    println!(
        "5 created, 0 duplicates. Direct revoke retained inherited access. Role revoke denied access."
    );
    Ok(())
}
