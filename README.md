# laravel-acl

[crates.io](https://crates.io/crates/laravel-acl) · [API documentation](https://docs.rs/laravel-acl/latest/laravel_acl/) · [SQLite example](https://github.com/yajra/laravel-acl-rust/tree/main/examples/sqlite)

Roles and permissions for Rust, ported from [yajra/laravel-acl 13.1.0](https://github.com/yajra/laravel-acl/tree/636ef430ea64110f62c435ba65214592a07d079d). The in-memory ACL uses only the standard library. The optional `framework` feature adds a Laravel for Rust service provider, SQLite migrations and authorization middleware.

## Installation

Choose one configuration for your application's `Cargo.toml`. For the optional Laravel integration, use `laravel-acl` 0.2.x with Laravel 0.4.x or `laravel-acl` 0.1.x with Laravel 0.3.0.

### In-memory ACL

```toml
[dependencies]
laravel-acl = "0.2"
```

### Laravel for Rust with SQLite

Enable `framework` to use `AclServiceProvider` and `DatabaseAcl`. If your app already depends on `laravel-rust`, enable `database-sqlite` on the existing entry and keep your other features.

```toml
[dependencies]
laravel-acl = { version = "0.2", features = ["framework"] }
laravel = { package = "laravel-rust", version = "0.4.0", default-features = false, features = ["database-sqlite"] }
```

## Quick start

The crate name in Rust code is `laravel_acl`. This example gives user 7 permission to update posts through the Editor role.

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

Use authenticated IDs and keep separate ACL instances for distinct user ID domains. The in-memory ACL lasts only as long as the instance. Your application manages users and persistence. Remove memberships and direct grants before reusing a user ID.

## Laravel integration

Import `laravel_acl::framework::AclServiceProvider`. In your application builder’s `with_providers` closure, call `providers.add(AclServiceProvider)`. Configure SQLite as the default connection, enable foreign keys and run your application's migrations. The migration that creates `users(id)` must run before the [ACL migration](https://github.com/yajra/laravel-acl-rust/tree/main/database/migrations).

The [example application](https://github.com/yajra/laravel-acl-rust/blob/main/examples/sqlite/src/main.rs) defines its own user model, session guard, typed `PostPolicy`, route middleware and MiniJinja view. Inject `Inject<DatabaseAcl>` in handlers. Pass the authenticated user ID from `Auth` to `DatabaseAcl::handle`. Never take this ID from request input.

The service reads a fresh transactional snapshot for each authenticated decision. A snapshot includes the permission catalog, relevant memberships, grants and guest role. Use one snapshot per user and discard it after writes. Changes to a snapshot only affect memory. Use the service methods to persist changes.

## Run the examples

Clone the repository to run the examples. The unpublished SQLite demo uses a local path dependency so it tests the checkout.

```sh
git clone https://github.com/yajra/laravel-acl-rust.git
cd laravel-acl-rust
cargo run --locked --example posts
cargo run --locked -p acl-demo -- acl:demo
cargo test --locked -p acl-demo
```

The [posts example](https://github.com/yajra/laravel-acl-rust/blob/main/examples/posts.rs) shows duplicate resource creation and revocation of direct and inherited permissions. The SQLite demo runs Laravel's HTTP stack in process against an isolated in-memory database. It checks `GET /permission` before the Editor role receives `create-posts` (401), after the grant (200) and after revocation (401). The demo exits after printing the results. The demo enables Laravel's `minijinja` feature for its views.

## SQLite queries and migrations

If you use SQLite directly, enable foreign keys on every connection and create `users(id)` first. Use a SQLite version with JSON and window functions.

| Constant | Usage |
| --- | --- |
| `SQLITE_UP` | Run the script in a transaction to create the ACL tables. The Laravel provider already registers this migration. |
| `SQLITE_DOWN` | Run the rollback script in a transaction on an isolated database to drop the ACL tables. |
| `SQLITE_HAVING_ROLES` | Bind one JSON array of integer role IDs and string slugs. |
| `SQLITE_COMBINED` | Bind one user ID to get ordered, unique permission slugs. |

## PHP compatibility

The [parity tests](https://github.com/yajra/laravel-acl-rust/blob/main/tests/parity.rs) cover the following behavior.

| PHP entry point | Rust API and boundaries |
| --- | --- |
| Permission::createResource | create_resource returns newly inserted IDs in action order. Look up metadata with permission. It skips existing slugs, including partial duplicates. ASCII title/slug approximation only. Non-ASCII and empty slugs return errors. |
| InteractsWithRole and InteractsWithPermission | Member selects users or inverse permission relationships. Target selects a user or role. Single operations resolve IDs, matching models or exact slugs. Map application enums via From to Key::Slug using the backed value or unit name. Invalid input types generally fail at compile time. Bulk Filter skips missing slugs. |
| attach, revoke and sync | Attach permits repeated pivot rows. Revoke counts removed rows. Sync validates all IDs before mutation, optionally detaches and reports Changes. No pivot attributes, touch events or timestamp management. |
| scopeHavingRoles and scopeHavingRolesBySlugs | having_roles filters supplied IDs in order using any matching Key. Empty filters deny. For SQLite, use `SQLITE_HAVING_ROLES`. |
| HasRoleAndPermission and GateRegistrar | combined deduplicates direct first. allows checks this union. allows_with delegates Class@method by permission name to an explicit callback. Missing handlers deny. No dynamic class loading. |
| HasRole and HasPermission | can_at_least and can_access use inherited permissions. The latter also accepts roles. role_can checks all requested permissions and rejects missing abilities even when duplicate grants could satisfy the PHP count. |
| Directives and guests | role_directive accepts the literal guest for anonymous users, roles_directive requires a user. can_at_least(None, ...) uses the guest role. Middleware always denies anonymous requests. |
| owns | owns mirrors the PHP key **name** comparison. Use None for non-string relation values. owns_by_id is a separate opt-in helper for numeric IDs. |
| RefreshPermissionsCache | Local metadata cache defaults to permissions.policies. Creation, save and deletion rebuild it. Grants are read live. No shared backend, cache failure recovery or cross-process invalidation. |
| Three middleware classes | authorize returns a Denial for role/permission (401, optional nested AJAX JSON) or any-permission (403). Role strings split on pipe or comma, permission lists on comma only. No implicit trimming. |
| AuthorizesPermissionResources | resource_ability maps controller methods with custom overrides. Register dotted abilities explicitly. Generated viewAny-posts does not grant posts.viewAny. Deny unknown methods. |

### Measured parity

The comparison uses [two additional PHP tests](https://github.com/yajra/laravel-acl-rust/blob/main/tests/php/MeasuredTest.php) extending the upstream TestCase and [the Laravel consumer tests](https://github.com/yajra/laravel-acl-rust/blob/main/examples/sqlite/src/tests.rs). Copy MeasuredTest.php into the isolated PHP package's tests directory and run `vendor/bin/phpunit tests/MeasuredTest.php`. The original PHP suite has 65 tests and 201 assertions. The two probes add 20 assertions. Both passed on PHP 8.4.27, Laravel 13.2.0 and Testbench 11.0.0, matching the results on PHP 8.5.12.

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

## Verification and releases

Run the [CI checks](https://github.com/yajra/laravel-acl-rust/blob/main/.github/workflows/ci.yml) and lint both workflows with `actionlint`. To check the full API documentation locally, run `cargo doc --locked -p laravel-acl --features framework --no-deps`. For PHP parity, also run the upstream tests, Pint, Rector in dry-run mode and PHPStan.

The [manual release workflow](https://github.com/yajra/laravel-acl-rust/blob/main/.github/workflows/publish.yml) uses Conventional Commits since the latest compatible release on crates.io. It requires permission to update `main` and Trusted Publishing configured for `publish.yml` and the `crates-io` environment. Dispatch it only for an authorized release. After a successful upload, the workflow matches the archive checksum and source commit before creating the GitHub release. If a release is missing, verify the registry entry first. The `sync_only` option can create tags and releases for multiple published versions.
