using System.Text;

namespace TempleteSite.Services;
using System;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Threading.Tasks;

public class NessusService
{
    private readonly HttpClient _httpClient;
    //FRIGGIN LEAVE THIS OUT BRO OMG
    private readonly string _accessKey = "put in ur own keys";
    private readonly string _secretKey = "put in ur own keys";

    public NessusService(HttpClient httpClient)
    {
        _httpClient = httpClient;
        _httpClient.DefaultRequestHeaders.Add("X-ApiKeys", $"accessKey={_accessKey}; secretKey={_secretKey}");
    }

    public async Task<bool> TestConnectionAsync()
    {
        try
        {
            var response = await _httpClient.GetAsync("login");
            // Check for success status code (200-299 range)
            return response.IsSuccessStatusCode;
        }
        catch (Exception ex)
        {
            // Handle errors (e.g., network issues, authentication failures)
            Console.WriteLine($"Error connecting to Nessus API: {ex.Message}");
            return false;
        }
    }


}
