namespace Revenant.Agent;

/// <summary>
/// Skeleton worker. Monitoring, version push, event streaming and signed-command execution
/// arrive in Prompt 1; the agent never acts on its own authority.
/// </summary>
public sealed class Worker(ILogger<Worker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        logger.LogInformation("Revenant agent skeleton started; no monitoring is implemented yet");

        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(1));
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            logger.LogDebug("Revenant agent heartbeat");
        }
    }
}
