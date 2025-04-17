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
            string query = "SELECT Password FROM User WHERE Username= '" + username +"'";
            _connection.Open();
            SQLiteCommand command = new SQLiteCommand(query, _connection);
            SQLiteDataReader _reader = command.ExecuteReader();
            if (_reader.Read())
            {
                if (_reader["Password"].ToString().Equals(password))
                {
                    _connection.Close();
                    return true;
                }
            }
            Console.WriteLine("Connected to SQLite!");
            
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Error: {ex.Message}");
            return false;
        }
        finally
        {
            _connection.Close();
        }
        return false;
    }
    //To shelve a vulnerability entry from the data page to the shelf pfage
    public async Task<bool> ShelveEntryAsync(string? toString, string? s, string? toString1, string? s1)
    {
        throw new NotImplementedException();
    }

    //To unshelve a vulnerability entry from the shelf page back to the data page
    public async Task<bool> RestoreEntryAsync(string? toString, string? s, string? toString1, string? s1)
    {
        throw new NotImplementedException();
    }
}