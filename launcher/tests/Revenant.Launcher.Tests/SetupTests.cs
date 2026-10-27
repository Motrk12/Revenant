using Revenant.Launcher;
using Xunit;

namespace Revenant.Launcher.Tests;

public sealed class SetupTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "revenant-launcher-" + Guid.NewGuid().ToString("N"));

    public SetupTests() => Directory.CreateDirectory(_root);

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private string MakeRepo(string name)
    {
        var repo = Path.Combine(_root, name);
        Directory.CreateDirectory(Path.Combine(repo, "backend"));
        Directory.CreateDirectory(Path.Combine(repo, "dashboard"));
        Directory.CreateDirectory(Path.Combine(repo, "infra"));
        File.WriteAllText(Path.Combine(repo, "tasks.ps1"), "");
        File.WriteAllText(Path.Combine(repo, "backend", "pyproject.toml"), "");
        return repo;
    }

    [Fact]
    public void Finds_the_repo_by_walking_up_from_a_subfolder()
    {
        var repo = MakeRepo("project");
        var deep = Path.Combine(repo, "dist", "launcher");
        Directory.CreateDirectory(deep);
        Assert.Equal(repo, RepoLocator.Find(null, [deep], baked: null));
    }

    [Fact]
    public void Falls_back_to_the_baked_in_path_when_copied_elsewhere()
    {
        // Nothing found by walking up (the exe was copied away from the project), so the path
        // baked in at publish time is used.
        var repo = MakeRepo("project");
        Assert.Equal(repo, RepoLocator.Find(null, [], baked: repo));
        Assert.Null(RepoLocator.Find(null, [], baked: Path.Combine(_root, "moved-away")));
    }

    [Fact]
    public void An_explicit_path_that_is_not_the_project_is_rejected()
    {
        Assert.Null(RepoLocator.Find(Path.Combine(_root, "nowhere"), [], baked: null));
    }

    [Fact]
    public void Parses_env_lines_skipping_comments_and_blanks()
    {
        var values = EnvFile.Parse(["# comment", "", "POSTGRES_PASSWORD=abc", "VAULT_AGENT_TOKEN = def "]);
        Assert.Equal("abc", values["POSTGRES_PASSWORD"]);
        Assert.Equal("def", values["VAULT_AGENT_TOKEN"]);
        Assert.Equal(2, values.Count);
    }

    [Fact]
    public void Fills_every_empty_key_with_its_own_secret()
    {
        var filled = EnvFile.FillSecrets("# keep me\r\nPOSTGRES_PASSWORD=\r\nVAULT_AGENT_TOKEN=\r\nSET=already\r\n");
        var values = EnvFile.Parse(filled.Split('\n'));
        Assert.Matches("^[0-9a-f]{48}$", values["POSTGRES_PASSWORD"]);
        Assert.Matches("^[0-9a-f]{48}$", values["VAULT_AGENT_TOKEN"]);
        Assert.NotEqual(values["POSTGRES_PASSWORD"], values["VAULT_AGENT_TOKEN"]);
        Assert.Equal("already", values["SET"]);
        Assert.Contains("# keep me", filled);
    }

    [Fact]
    public void Creates_infra_env_once_and_never_overwrites_it()
    {
        var repo = MakeRepo("project");
        File.WriteAllText(Path.Combine(repo, "infra", ".env.example"), "VAULT_AGENT_TOKEN=\nVAULT_BACKEND_TOKEN=\n");

        var (first, created) = EnvFile.LoadOrCreate(repo);
        Assert.True(created);
        var (second, createdAgain) = EnvFile.LoadOrCreate(repo);
        Assert.False(createdAgain);
        Assert.Equal(first["VAULT_AGENT_TOKEN"], second["VAULT_AGENT_TOKEN"]);
        Assert.NotEqual(first["VAULT_AGENT_TOKEN"], first["VAULT_BACKEND_TOKEN"]);
    }

    [Fact]
    public void Builds_a_sqlite_url_with_forward_slashes()
    {
        var url = Paths.SqliteUrl(@"C:\Users\me\AppData\Local\Revenant\revenant.db");
        Assert.Equal("sqlite:///C:/Users/me/AppData/Local/Revenant/revenant.db", url);
    }

    [Fact]
    public void Parses_options_and_rejects_unknown_ones()
    {
        var o = Options.Parse(["--no-browser", "--with-agent-api", "--port", "8080"]);
        Assert.False(o.OpenBrowser);
        Assert.True(o.WithAgentApi);
        Assert.Equal(8080, o.BackendPort);
        Assert.Throws<ArgumentException>(() => Options.Parse(["--bogus"]));
    }

    [Fact]
    public void Adds_a_missing_secret_without_touching_the_rest()
    {
        Assert.Equal("A=1\nOPERATOR_TOKEN=abc\n", EnvFile.WithSecret("A=1\n", "OPERATOR_TOKEN", "abc"));
        Assert.Equal("A=1\r\nOPERATOR_TOKEN=abc\r\n", EnvFile.WithSecret("A=1\r\n", "OPERATOR_TOKEN", "abc"));
        Assert.Equal("A=1\nOPERATOR_TOKEN=abc\n", EnvFile.WithSecret("A=1", "OPERATOR_TOKEN", "abc"));
        // An empty KEY= line from .env.example is filled in place.
        Assert.Equal("OPERATOR_TOKEN=abc\nB=2\n", EnvFile.WithSecret("OPERATOR_TOKEN=\nB=2\n", "OPERATOR_TOKEN", "abc"));
    }

    [Fact]
    public void Ensures_the_operator_token_once()
    {
        var repo = MakeRepo("lan");
        File.WriteAllText(Path.Combine(repo, "infra", ".env"), "VAULT_AGENT_TOKEN=a\n");
        var values = EnvFile.Parse(File.ReadAllLines(Path.Combine(repo, "infra", ".env")));

        var first = EnvFile.EnsureSecret(repo, "OPERATOR_TOKEN", values);
        var again = EnvFile.EnsureSecret(repo, "OPERATOR_TOKEN",
            EnvFile.Parse(File.ReadAllLines(Path.Combine(repo, "infra", ".env"))));

        Assert.Equal(48, first.Length);
        Assert.Equal(first, again);
        Assert.True(Options.Parse(["--lan"]).Lan);
    }

    [Fact]
    public void A_double_click_serves_the_network_and_the_agents()
    {
        var o = Options.Parse([]);
        Assert.True(o.Lan);
        Assert.True(o.WithAgentApi);

        var local = Options.Parse(["--local-only"]);
        Assert.False(local.Lan);
        Assert.False(local.WithAgentApi);
    }

    [Fact]
    public void The_respond_threshold_is_remembered_in_the_env_file()
    {
        var env = new Dictionary<string, string> { ["RESPOND_THRESHOLD"] = "0.73" };
        Assert.Equal(0.73, Options.Parse([]).EffectiveRespondThreshold(env));
        Assert.Equal(0.9, Options.Parse(["--respond-threshold", "0.9"]).EffectiveRespondThreshold(env)); // the flag wins
        Assert.Null(Options.Parse([]).EffectiveRespondThreshold(new Dictionary<string, string>()));
        Assert.Throws<ArgumentException>(() =>
            Options.Parse([]).EffectiveRespondThreshold(new Dictionary<string, string> { ["RESPOND_THRESHOLD"] = "0.2" }));
    }

    [Theory]
    [InlineData("0.75", 0.75)]
    [InlineData("1", 1.0)]
    public void Parses_a_respond_threshold(string value, double expected)
    {
        Assert.Equal(expected, Options.Parse(["--respond-threshold", value]).RespondThreshold);
        Assert.Null(Options.Parse([]).RespondThreshold);
    }

    [Theory]
    [InlineData("0.5")]   // must sit above the alert threshold, or alerts would respond
    [InlineData("1.2")]
    [InlineData("0,75")]  // invariant culture only
    [InlineData("high")]
    public void Rejects_a_respond_threshold_out_of_range(string value)
    {
        Assert.Throws<ArgumentException>(() => Options.Parse(["--respond-threshold", value]));
    }
}
