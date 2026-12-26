package com.ricardo.auth.repository.PasswordResetToken;

import com.ricardo.auth.autoconfig.AuthProperties;
import com.ricardo.auth.domain.passwordresettoken.PasswordResetToken;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

import javax.sql.DataSource;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * The type Postgre sql password reset token repository.
 */
public class PostgreSqlPasswordResetTokenRepository implements PasswordResetTokenRepository {

    private static final Logger logger = LoggerFactory.getLogger(PostgreSqlPasswordResetTokenRepository.class);
    private static final Pattern SAFE_TABLE_NAME_PATTERN = Pattern.compile("^[a-zA-Z_][a-zA-Z0-9_]*$");
    private final JdbcTemplate jdbcTemplate;
    private final String tableName;
    private final PasswordResetTokenRowMapper rowMapper = new PasswordResetTokenRowMapper();

    /**
     * Instantiates a new Postgre sql password reset token repository.
     *
     * @param dataSource     the data source
     * @param authProperties the auth properties
     */
    public PostgreSqlPasswordResetTokenRepository(DataSource dataSource, AuthProperties authProperties) {
        this.jdbcTemplate = new JdbcTemplate(dataSource);
        this.tableName = validateTableName(authProperties.getRepository().getDatabase().getPasswordResetTokensTable());
    }

    @Override
    public Optional<PasswordResetToken> findByTokenAndNotUsed(String token) {
        String sql = "SELECT * FROM " + getTableName() + " WHERE token = ? AND used = false AND expiry_date > NOW()";
        try {
            PasswordResetToken result = jdbcTemplate.queryForObject(sql, rowMapper, token);
            return Optional.ofNullable(result);
        } catch (EmptyResultDataAccessException e) {
            return Optional.empty();
        }
    }

    @Override
    public void invalidateTokensForUser(String email, Instant now) {
        String sql = "UPDATE " + getTableName() + " SET used = true, used_at = ? WHERE email = ? AND used = false";
        jdbcTemplate.update(sql, Timestamp.from(now), email);
    }

    @Override
    public int countResetAttemptsForEmailSince(String email, Instant since) {
        String sql = """
                SELECT COUNT(*) FROM %s prt 
                JOIN users u ON prt.email = u.email 
                WHERE u.email = ? AND prt.created_at > ?
                """.formatted(getTableName());
        return jdbcTemplate.queryForObject(sql, Integer.class, email, Timestamp.from(since));
    }


    @Override
    public PasswordResetToken saveToken(PasswordResetToken token) {
        if (token.getId() == null) {
            return insertToken(token);
        } else {
            return updateToken(token);
        }
    }

    private PasswordResetToken insertToken(PasswordResetToken token) {
        String sql = """
                INSERT INTO %s (token, email, expiry_date, used, used_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                RETURNING id
                """.formatted(getTableName());

        UUID id = jdbcTemplate.queryForObject(sql, UUID.class,
                token.getToken(),
                token.getEmail(),
                Timestamp.from(token.getExpiryDate()),
                token.isUsed(),
                token.getUsedAt() != null ? Timestamp.from(token.getUsedAt()) : null,
                Timestamp.from(token.getCreatedAt())
        );

        token.setId(id);
        return token;
    }

    private PasswordResetToken updateToken(PasswordResetToken token) {
        String sql = """
                UPDATE %s SET used = ?, used_at = ? 
                WHERE id = ?
                """.formatted(getTableName());

        jdbcTemplate.update(sql,
                token.isUsed(),
                token.getUsedAt() != null ? Timestamp.from(token.getUsedAt()) : null,
                token.getId()
        );

        return token;
    }

    @Override
    public void deleteExpiredTokens(Instant before) {
        String sql = "DELETE FROM " + getTableName() + " WHERE expiry_date < ? OR used = true";
        jdbcTemplate.update(sql, Timestamp.from(before));
    }

    @Override
    public boolean existsByTokenAndNotUsed(String token) {
        return findByTokenAndNotUsed(token).isPresent();
    }

    @Override
    public int consumeTokenIfValid(String tokenHash, Instant now) {
        String sql = "UPDATE " + getTableName() + " SET used = true, used_at = ? WHERE token = ? AND used = false AND expiry_date > ?";
        Timestamp ts = Timestamp.from(now);
        return jdbcTemplate.update(sql, ts, tokenHash, ts);
    }

    @Override
    public void markTokenAsUsed(String token, Instant usedAt) {
        String sql = "UPDATE " + getTableName() + " SET used = true, used_at = ? WHERE token = ?";
        jdbcTemplate.update(sql, Timestamp.from(usedAt), token);
    }

    private String getTableName() {
        return tableName;
    }

    private String validateTableName(String configuredTableName) {
        if (configuredTableName == null || configuredTableName.isBlank()) {
            throw new IllegalArgumentException("Password reset tokens table name cannot be null or blank");
        }

        String normalizedTableName = configuredTableName.trim();
        if (!SAFE_TABLE_NAME_PATTERN.matcher(normalizedTableName).matches()) {
            throw new IllegalArgumentException("Invalid password reset tokens table name: " + normalizedTableName);
        }

        return normalizedTableName;
    }

    private static class PasswordResetTokenRowMapper implements RowMapper<PasswordResetToken> {
        @Override
        public PasswordResetToken mapRow(ResultSet rs, int rowNum) throws SQLException {
            PasswordResetToken token = new PasswordResetToken(rs.getString("token"), rs.getString("email"), rs.getTimestamp("expiry_date").toInstant());
            token.setId(UUID.fromString(rs.getString("id")));
            token.setUsed(rs.getBoolean("used"));
            if (rs.getTimestamp("used_at") != null) {
                token.setUsedAt(rs.getTimestamp("used_at").toInstant());
            }
            token.setCreatedAt(rs.getTimestamp("created_at").toInstant());
            return token;
        }
    }
}
