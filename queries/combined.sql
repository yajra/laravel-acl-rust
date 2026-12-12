-- Bind ?1 to the authenticated user ID. Preserve the first occurrence of each slug.
WITH grants AS (
    SELECT p.slug, 0 AS inherited, pu.id AS membership, 0 AS attachment
    FROM permission_user pu JOIN permissions p ON p.id = pu.permission_id
    WHERE pu.user_id = ?1
    UNION ALL
    SELECT p.slug, 1, ru.id, pr.id
    FROM role_user ru JOIN permission_role pr ON pr.role_id = ru.role_id
    JOIN permissions p ON p.id = pr.permission_id
    WHERE ru.user_id = ?1
), ranked AS (
    SELECT *, row_number() OVER (
        PARTITION BY slug ORDER BY inherited, membership, attachment
    ) AS occurrence
    FROM grants
)
SELECT slug FROM ranked WHERE occurrence = 1
ORDER BY inherited, membership, attachment;
