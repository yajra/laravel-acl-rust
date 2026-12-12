# laravel-acl 0.1.0

Rust port of [yajra/laravel-acl 13.1.0](https://github.com/yajra/laravel-acl/tree/636ef430ea64110f62c435ba65214592a07d079d). Default and minimal builds use only the standard library. The optional `framework` feature adds a Laravel for Rust 0.3.0 service provider, SQLite migrations and authorization middleware.

## Use from a sibling application

```toml
[dependencies]
laravel-acl = { path = "../laravel-acl-rust" }
```

```rust
use laravel_acl::{Acl, Error, Member, Target};

fn main() -> Result<(), Error> {
    let mut acl = Acl::default();
    acl.create_resource("Posts", false)?;
    let editor = acl.create_role("Editor", "editor", None, false)?;
    acl.attach_role(Member::User(7), editor)?;
    acl.grant(Target::Role(editor), "update-posts")?;
    assert!(acl.allows(Some(7), "update-posts"));
    Ok(())
}
```

Run `cargo run --locked --example posts` for duplicate creation and both revoke paths.
Use trusted authenticated IDs. Keep separate ACL instances for distinct user ID domains.
In-memory state lasts for the life of the instance. The caller owns user existence, deletion and any persistence. Remove both memberships and direct grants before reusing a user ID.

## Behavior covered by tests/parity.rs

| PHP entry point | Rust API and boundaries |
| --- | --- |
| Permission::createResource | create_resource returns newly inserted IDs in action order. Look up metadata with permission. It skips existing slugs, including partial duplicates. ASCII title/slug approximation only. Non-ASCII and empty slugs return errors. |
| InteractsWithRole and InteractsWithPermission | Member selects users or inverse permission relationships. Target selects a user or role. Single operations resolve IDs, matching models or exact slugs. Map application enums via From to Key::Slug using the backed value or unit name. Invalid input types generally fail at compile time. Bulk Filter skips missing slugs. |
| attach, revoke and sync | Attach permits repeated pivot rows. Revoke counts removed rows. Sync validates all IDs before mutation, optionally detaches and reports Changes. No pivot attributes, touch events or timestamp management. |
| scopeHavingRoles and scopeHavingRolesBySlugs | having_roles filters supplied IDs in order using any matching Key. Empty filters deny. SQL equivalent below. |
| HasRoleAndPermission and GateRegistrar | combined deduplicates direct first. allows checks this union. allows_with delegates Class@method by permission name to an explicit callback. Missing handlers deny. No dynamic class loading. |
| HasRole and HasPermission | can_at_least and can_access use inherited permissions. The latter also accepts roles. role_can checks all requested permissions and rejects missing abilities even when duplicate grants could satisfy the PHP count. |
| Directives and guests | role_directive accepts the literal guest for anonymous users, roles_directive requires a user. can_at_least(None, ...) uses the guest role. Middleware always denies anonymous requests. |
| owns | owns mirrors the PHP key **name** comparison. Use None for non-string relation values. owns_by_id is a separate opt-in helper for numeric IDs. |
| RefreshPermissionsCache | Local metadata cache defaults to permissions.policies. Creation, save and deletion rebuild it. Grants are read live. No shared backend, cache failure recovery or cross-process invalidation. |
| Three middleware classes | authorize returns a Denial for role/permission (401, optional nested AJAX JSON) or any-permission (403). Role strings split on pipe or comma, permission lists on comma only. No implicit trimming. |
| AuthorizesPermissionResources | resource_ability maps controller methods with custom overrides. Register dotted abilities explicitly. Generated viewAny-posts does not grant posts.viewAny. Deny unknown methods. |

## SQLite

Enable foreign keys per connection. The app supplies users(id). Run SQLITE_UP and SQLITE_DOWN as scripts in a transaction. SQLITE_HAVING_ROLES takes one bound JSON array of integer IDs and string slugs. SQLITE_COMBINED takes one bound user ID and returns ordered, unique slugs. Use SQLite with JSON and window functions. The provider registers SQLITE_UP. Laravel runs forward migrations. SQLITE_DOWN is available for explicit rollback on an isolated database. The standalone SQL tests use Python sqlite3. The Laravel application tests also run both queries through the framework connection.

## Laravel for Rust 0.3.0

```toml
[dependencies]
laravel-acl = { path = "../laravel-acl-rust", features = ["framework"] }
laravel = { package = "laravel-rust", version = "=0.3.0", default-features = false, features = ["database-sqlite"] }
```

Register the provider on your application builder and run the application's migrations. Use an earlier migration for users(id). This version targets a SQLite default connection with foreign keys enabled.

```rust
# #[cfg(feature = "framework")]
# {
use laravel_acl::framework::AclServiceProvider;

laravel::Application::configure()
    .with_providers(|providers| {
        providers.add(AclServiceProvider);
    });
# }
```

[The consumer](examples/sqlite/src/main.rs) defines its own user model, session guard, typed PostPolicy, route middleware and MiniJinja view. Inject `Inject<DatabaseAcl>` in handlers. The middleware passes the authenticated ID from Auth to `DatabaseAcl::handle`. Never take this ID from request input. The service reads a fresh transactional snapshot on each authenticated decision. Use one snapshot for one user and discard it after writes. A snapshot includes the permission catalog, relevant memberships, grants and guest role. Editing the snapshot only changes memory. Use the service methods for persistent writes.

```sh
cargo run --locked -p acl-demo -- acl:demo
cargo test --locked -p acl-demo
```

The demo runs the full HTTP stack in process against isolated in-memory SQLite. It verifies denied, allowed and revoked responses (401, 200, 401). Both the demo and tests use Laravel's testing configuration. The consumer alone enables Laravel's minijinja feature.

### Measured parity

The comparison uses [two additional PHP tests](tests/php/MeasuredTest.php) extending the upstream TestCase and [the Laravel consumer tests](examples/sqlite/src/tests.rs). Copy MeasuredTest.php into the isolated PHP package's tests directory and run `vendor/bin/phpunit tests/MeasuredTest.php`. The original PHP suite has 65 tests and 201 assertions. The two probes add 20 assertions. Both passed on PHP 8.4.27, Laravel 13.2.0 and Testbench 11.0.0, matching the supplied PHP 8.5.12 observations.

Both runs created viewAny-posts, view-posts, create-posts, update-posts and delete-posts in order with system false, then zero rows on repeat. For create-posts the measured values were identical.

| State | Gate | canAtLeast | Direct rows | Role rows | Combined |
| --- | --- | --- | --- | --- | --- |
| Initial | false | false | 0 | 0 | 0 |
| Direct | true | false | 1 | 0 | 1 |
| Both | true | true | 1 | 1 | 1 |
| Inherited | true | true | 0 | 1 | 1 |
| Revoked | false | false | 0 | 0 | 0 |

Repeated direct grants produce two rows and one slug. Revoke returns two. Repeated role grants give true for role_can_slug, false for role_can with one requested slug, true for an empty all-list and false for an empty any-list. Missing grant_by_slug returns false and makes no change. Strict grant returns an error in place of ModelNotFoundException. Guest role and permission AJAX failures match the complete 401 JSON body. The any-permission response is 403 with the PHP abort message. Guest directive results and ownership are described above.

### Boundaries

* SQLite writes cover resources, roles, memberships, permission grants, revocations and transactional sync. Custom permission definitions, metadata edits, inverse edits and deletion can use application SQL. The richer in-memory API does not automatically persist. No other driver or on-disk restart test is claimed.
* The core metadata cache is local. The database service reads live state without a cross-request cache. This favors revocation correctness and currently reads the permission catalog on each snapshot.
* Typed policies and explicit MiniJinja values replace dynamic PHP registration and Blade directives. Unhandled Class@method policies deny. Guest middleware denies even when the guest directive allows. Outside AJAX the adapter returns plain denial text. Missing middleware capabilities never grant access.
* The SQLite migration and service use integer IDs. The consuming application owns model mapping and authentication. No other direct Rust dependency is required.

## Verification and release

Run the checks in .github/workflows/ci.yml and lint both workflows with actionlint. The adapted release scripts follow the supplied templates and the yajra/laravel-datatables-rust workflows. Publication requires separate authorization and setup. Require PHP tests, Pint, Rector dry run and PHPStan as well as port checks before a PR.

The manual publish workflow requires a separately authorized clean initial release, Trusted Publishing for publish.yml and environment crates-io, and permission to update main. On main it plans from Conventional Commits and runs CI before a version bump, dry run, push, upload and GitHub release. Only dispatch with explicit release authorization. After an upload with a missing release, first verify the registry entry and checksum. An authorized sync_only run checks existing stable non-yanked versions through the manifest major against main history and may create multiple public tags and releases. Review conflicts before recovery.
