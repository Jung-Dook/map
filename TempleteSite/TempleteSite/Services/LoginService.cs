namespace TempleteSite.Services;
using System.Security.Cryptography;
using System.Text;

public class LoginService
{
    static string ComputeSha256Hash(string rawData)
        {
            using (SHA256 sha256 = SHA256.Create())
            {
                byte[] bytes = sha256.ComputeHash(Encoding.UTF8.GetBytes(rawData));
    
                StringBuilder builder = new StringBuilder();
                foreach (byte b in bytes)
                {
                    builder.Append(b.ToString("x2"));
                }
                return builder.ToString();
            }
        }
    private string HashPassword(string password)
    {
        string hashedPss = ComputeSha256Hash(password);
        return hashedPss;
    }
    public bool ValidateCredentials(string username, string password)
    {
        SQLiteConnector connector = new SQLiteConnector();
        string hashedPss = HashPassword(password);
        bool validCredentials = connector.GatherCredentials(username, hashedPss);
        return validCredentials;
    }
    
}