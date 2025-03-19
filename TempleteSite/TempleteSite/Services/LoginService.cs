namespace TempleteSite.Services;

public class LoginService
{
    private string username = "";
    private string password = "";
    private void GetCredentials(string username, string password)
    {
        this.username = username;
        this.password = password;
        
    }
    
}