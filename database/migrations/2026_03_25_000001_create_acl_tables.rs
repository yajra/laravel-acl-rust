pub async fn migrate(tx: &mut laravel::db::Transaction<'_>) -> laravel::Result<()> {
    tx.query(crate::SQLITE_UP).unprepared().await?;
    Ok(())
}
