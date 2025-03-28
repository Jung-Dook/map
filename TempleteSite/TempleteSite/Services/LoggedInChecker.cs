using Microsoft.AspNetCore.Mvc;

namespace TemplateSite.Services;

public class LoggedInChecker
{
    private static bool IsLoggedIn = false;

    public static bool GetLoggedIn()
    {
        return IsLoggedIn;
    }

    public static void SetLoggedIn()
    {
        IsLoggedIn = true;
    }
}