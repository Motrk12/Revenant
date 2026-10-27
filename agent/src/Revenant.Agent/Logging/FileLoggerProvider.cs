using System.Text;
using Microsoft.Extensions.Logging;

namespace Revenant.Agent.Logging;

/// <summary>
/// One readable line per message in logs\agent.log next to the program. As a Windows service the
/// agent has no console, and the Revenant Agent window's "Open log" needs somewhere to point.
/// The file is rolled to agent.1.log at 5 MB so it cannot fill the disk.
/// </summary>
public sealed class FileLoggerProvider : ILoggerProvider
{
    private const long MaxBytes = 5 * 1024 * 1024;
    private readonly string _path;
    private readonly object _gate = new();

    public FileLoggerProvider(string directory)
    {
        Directory.CreateDirectory(directory);
        _path = Path.Combine(directory, "agent.log");
    }

    public ILogger CreateLogger(string categoryName) => new FileLogger(this, categoryName[(categoryName.LastIndexOf('.') + 1)..]);

    public void Dispose()
    {
    }

    private void Write(string line)
    {
        lock (_gate)
        {
            try
            {
                if (File.Exists(_path) && new FileInfo(_path).Length > MaxBytes)
                {
                    File.Move(_path, Path.ChangeExtension(_path, ".1.log"), overwrite: true);
                }

                File.AppendAllText(_path, line + Environment.NewLine, Encoding.UTF8);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // logging must never take the agent down
            }
        }
    }

    private sealed class FileLogger(FileLoggerProvider provider, string category) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Information;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            if (!IsEnabled(logLevel))
            {
                return;
            }

            var level = logLevel switch
            {
                LogLevel.Information => "info ",
                LogLevel.Warning => "WARN ",
                LogLevel.Error => "ERROR",
                _ => "CRIT ",
            };
            var line = $"{DateTime.Now:yyyy-MM-dd HH:mm:ss} {level} {category}: {formatter(state, exception)}";
            // A failure's stack belongs in the file only when something actually broke.
            if (exception is not null)
            {
                line += logLevel >= LogLevel.Error ? Environment.NewLine + exception : $" ({exception.Message})";
            }

            provider.Write(line);
        }
    }
}
