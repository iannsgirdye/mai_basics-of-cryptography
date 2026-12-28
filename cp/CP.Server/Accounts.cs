using System.Security.Cryptography;
using CP.Contracts;
using Npgsql;

namespace CP.Server;

internal sealed class Accounts(NpgsqlDataSource database)
{
    private const int Iterations = 600_000;

    public async Task InitializeAsync()
    {
        await using var command = database.CreateCommand("""
            CREATE TABLE IF NOT EXISTS cp_users (
                id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                login varchar(50) NOT NULL UNIQUE,
                salt bytea NOT NULL,
                password_hash bytea NOT NULL,
                iterations integer NOT NULL
            );
            CREATE TABLE IF NOT EXISTS cp_sessions (
                token_hash bytea PRIMARY KEY,
                user_id bigint NOT NULL REFERENCES cp_users(id) ON DELETE CASCADE,
                expires_at timestamptz NOT NULL
            );
            CREATE INDEX IF NOT EXISTS cp_expiry ON cp_sessions(expires_at);
            """);

        await command.ExecuteNonQueryAsync();
    }

    private static byte[] Hash(string password, byte[] salt, int iterations)
        => Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA256, 32);

    public async Task<bool> RegisterAsync(Credentials credentials, CancellationToken token)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        await using var command = database.CreateCommand("""
            INSERT INTO cp_users(login, salt, password_hash, iterations)
            VALUES ($1, $2, $3, $4) ON CONFLICT (login) DO NOTHING
            """);

        command.Parameters.AddWithValue(credentials.Login.ToLowerInvariant());
        command.Parameters.AddWithValue(salt);
        command.Parameters.AddWithValue(Hash(credentials.Password, salt, Iterations));
        command.Parameters.AddWithValue(Iterations);

        return await command.ExecuteNonQueryAsync(token) == 1;
    }

    public async Task<Session?> LoginAsync(Credentials credentials, CancellationToken token)
    {
        long? id = null;
        byte[] salt = new byte[16], expected = new byte[32];
        int iterations = Iterations;

        await using (var query = database.CreateCommand(
            "SELECT id, salt, password_hash, iterations FROM cp_users WHERE login = $1"))
        {
            query.Parameters.AddWithValue(credentials.Login.ToLowerInvariant());
            await using var row = await query.ExecuteReaderAsync(token);

            if (await row.ReadAsync(token))
            {
                id = row.GetInt64(0);
                salt = row.GetFieldValue<byte[]>(1);
                expected = row.GetFieldValue<byte[]>(2);
                iterations = row.GetInt32(3);
            }
        }

        var actual = Hash(credentials.Password, salt, iterations);

        if (!CryptographicOperations.FixedTimeEquals(actual, expected) || id is null)
        {
            return null;
        }

        var secret = RandomNumberGenerator.GetBytes(32);
        await using var command = database.CreateCommand("""
            WITH expired AS (DELETE FROM cp_sessions WHERE expires_at <= now())
            INSERT INTO cp_sessions(token_hash, user_id, expires_at)
            VALUES ($1, $2, now() + interval '1 hour') RETURNING expires_at
            """);

        command.Parameters.AddWithValue(SHA256.HashData(secret));
        command.Parameters.AddWithValue(id.Value);
        var expires = (DateTime)(await command.ExecuteScalarAsync(token))!;

        return new Session(Convert.ToHexString(secret), expires);
    }

    public async Task<long?> OwnerAsync(byte[] hash, CancellationToken token)
    {
        await using var query = database.CreateCommand(
            "SELECT user_id FROM cp_sessions WHERE token_hash = $1 AND expires_at > now()");
        query.Parameters.AddWithValue(hash);

        return await query.ExecuteScalarAsync(token) as long?;
    }

    public async Task LogoutAsync(byte[] hash, CancellationToken token)
    {
        await using var command = database.CreateCommand("DELETE FROM cp_sessions WHERE token_hash = $1");
        command.Parameters.AddWithValue(hash);
        await command.ExecuteNonQueryAsync(token);
    }
}
