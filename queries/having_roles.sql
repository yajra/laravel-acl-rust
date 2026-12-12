-- Bind ?1 to a JSON array of integer role IDs and string slugs.
SELECT users.*
FROM users
WHERE EXISTS (
    SELECT 1 FROM role_user AS membership
    JOIN roles ON roles.id = membership.role_id
    JOIN json_each(?1) AS wanted
      ON (wanted.type = 'integer' AND wanted.value = roles.id)
      OR (wanted.type = 'text' AND wanted.value = roles.slug)
    WHERE membership.user_id = users.id
)
ORDER BY users.id;
