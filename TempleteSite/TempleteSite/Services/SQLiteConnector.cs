using System.Data;

namespace TempleteSite.Services;
using System;
using System.Data.SQLite;
using System.Threading.Tasks;
using Models;

public class SQLiteConnector
{
    private static readonly string _connectionString =
        "Data Source=" + Path.Combine(Directory.GetCurrentDirectory(), "Scripts", "vuln_data.db") + ";Version=3;";

    private readonly SQLiteConnection _connection;
    
    public SQLiteConnector()
    {
        _connection = new SQLiteConnection(_connectionString);
    }

    public async Task<bool> TestConnectionAsync()
    {
        bool result = false;
        try
        {
            _connection.Open();
            Console.WriteLine("Connected to SQLite!");
            result = true;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Error: {ex.Message}");
        }
        finally
        {
            _connection.Close();
        }
        return result;
    }
    private SQLiteConnection GetConnection()
    {
        return new SQLiteConnection(_connectionString);
    }
    public DataTable GatherData()
    {
        DataTable result = new DataTable("Vulnerabilities");
        try
        {
            string query = "SELECT * FROM Vulnerability";
            SQLiteCommand command = new SQLiteCommand(query, _connection);
            SQLiteDataAdapter _adapter = new SQLiteDataAdapter(command);
            _connection.Open();
            Console.WriteLine("Connected to SQLite!");
            _adapter.Fill(result);
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Error: {ex.Message}");
        }
        finally
        {
            _connection.Close();
        }
        return result;
    }
    
    public bool GatherCredentials(string username, string password)
    {
        try
        {
            string query = "SELECT Password FROM User WHERE Username = @Username";

            using (var connection = new SQLiteConnection(_connectionString))
            {
                connection.Open();
                using (var command = new SQLiteCommand(query, connection))
                {
                    command.Parameters.AddWithValue("@Username", username);

                    using (var reader = command.ExecuteReader())
                    {
                        if (reader.Read())
                        {
                            return reader["Password"].ToString().Equals(password);
                        }
                    }
                }
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Error: {ex.Message}");
            return false;
        }

        return false;
    }

    public void ShelveData(string host, string description)
    {
        using var conn = GetConnection();
        try
        {
            conn.Open();
            string query = "UPDATE Vulnerability SET Shelved = 1 WHERE Host= '" + host +"' AND Description= '" + description + "'";
            SQLiteCommand command = new SQLiteCommand(query, conn);
            command.ExecuteNonQuery();
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Error: {ex.Message}");
        }
        finally
        {
            conn.Close();
        }
        Console.WriteLine("Shelved to SQLite!");
    }

    public void UnshelveData(string host, string description)
    {
        using var conn = GetConnection();
        try
        {
            conn.Open();
            string query = "UPDATE Vulnerability SET Shelved = 0 WHERE Host= '" + host + "' AND Description= '" +
                           description + "'";
            SQLiteCommand command = new SQLiteCommand(query, conn);
            command.ExecuteNonQuery();
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Error: {ex.Message}");
        }
        finally
        {
            conn.Close();
        }

        Console.WriteLine("Unshelved to SQLite!");
    }
    
    public bool ResolveData(string resolvedEmail, string host, string desc)
    {
        string query = @"
                        Update Vulnerability
                        Set Resolved = 1, Resolved_By = @ResolvedEmail
                        WHERE Host = @Host and Description = @Desc";
        try
        {
            using (var connection = new SQLiteConnection(_connectionString)) // replace with your connection string
            {
                connection.Open();
                var command = new SQLiteCommand(query, connection);
                command.Parameters.AddWithValue("@ResolvedEmail", resolvedEmail);
                command.Parameters.AddWithValue("@Desc", desc);
                command.Parameters.AddWithValue("@Host", host);
                command.ExecuteNonQuery();
            }
        }
        catch (SQLiteException e)
        {
            Console.WriteLine(e);
            return false;
        }
        return true;
    }
    
    public bool UpdateEmail(string email, string host, string desc)
    {
        string query = @"
                        Update Vulnerability
                        Set OwnerEmail = @Email
                        WHERE Host = @Host and Description = @Desc";
        try
        {
            using (var connection = new SQLiteConnection(_connectionString)) // replace with your connection string
            {
                connection.Open();
                var command = new SQLiteCommand(query, connection);
                command.Parameters.AddWithValue("@Email", email);
                command.Parameters.AddWithValue("@Desc", desc);
                command.Parameters.AddWithValue("@Host", host);
                command.ExecuteNonQuery();
            }
        }
        catch (SQLiteException e)
        {
            Console.WriteLine(e);
            return false;
        }
        return true;
    }
}