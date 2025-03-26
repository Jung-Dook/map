using TemplateSite.Services;
using TempleteSite.Components;
using TempleteSite.Services;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.
builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents();

builder.Services.AddHttpClient<NessusService>(client =>
{
    client.BaseAddress = new Uri("https://transcribe.ship.edu:8834/");
});

builder.Services.AddScoped<LoginService>();
builder.Services.AddSingleton<SQLiteConnector>();
builder.Services.AddSingleton<LoggedInChecker>();

var app = builder.Build();

// Configure the HTTP request pipeline.
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error", createScopeForErrors: true);
    // The default HSTS value is 30 days. You may want to change this for production scenarios, see https://aka.ms/aspnetcore-hsts.
    app.UseHsts();
}

app.UseHttpsRedirection();


app.UseAntiforgery();
app.MapStaticAssets();
app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode();

app.Run();