pub async fn migrate(tx: &mut laravel::db::Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("users", |table| {
            table.id();
            table.string("email").unique();
            table.string("password");
            table.string("remember_token").nullable();
        })
        .await
}
