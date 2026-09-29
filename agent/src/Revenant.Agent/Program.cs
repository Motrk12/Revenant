using Revenant.Agent;

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options => options.ServiceName = "Revenant Agent");
builder.Services.AddHostedService<Worker>();

builder.Build().Run();
