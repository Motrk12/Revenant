using System.Diagnostics;
using System.Security.Cryptography.X509Certificates;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;
using Revenant.Agent.Communication;
using Revenant.Agent.Configuration;
using Revenant.Agent.Enrollment;

namespace Revenant.Agent.App;

/// <summary>
/// The Revenant Agent window. Two pages: "connect this PC" (find the server, type the one-time code,
/// pick a folder) and "status" (protected or not, the server, the mode, the folders). Everything
/// the agent used to need a terminal or a hand-edited appsettings.json for happens here.
/// </summary>
internal sealed class MainForm : Form
{
    private static readonly Color Ground = Color.FromArgb(0x10, 0x17, 0x1d);
    private static readonly Color Accent = Color.FromArgb(0x2b, 0x8a, 0x6e);
    private static readonly Color Muted = Color.FromArgb(0x5f, 0x6b, 0x76);
    private static readonly Color Good = Color.FromArgb(0x2b, 0x8a, 0x6e);
    private static readonly Color Warning = Color.FromArgb(0xd0, 0x8a, 0x1e);
    private static readonly Color Off = Color.FromArgb(0x9a, 0xa4, 0xad);

    // Every size here is written for a 100% screen and scaled by S(). Fonts are in points and scale
    // by themselves; pixel sizes do not, so on a 125-150% laptop screen the text used to outgrow
    // the window.
    private static readonly float ScreenScale = MeasureScreenScale();
    private static readonly int ContentWidth = S(520);

    private readonly string _dir;
    private readonly string _settingsPath;
    private readonly string _statusPath;
    private readonly AgentService _service;
    private readonly System.Windows.Forms.Timer _timer = new() { Interval = 2000 };

    // connect page
    private readonly Panel _connectPage = new() { Dock = DockStyle.Fill, AutoScroll = true };
    private readonly TextBox _server = new() { Width = S(360) };
    private readonly Label _serverHint = Hint("");
    // Typed as shown in the console (lowercase); the server ignores case and spaces anyway.
    private readonly TextBox _code = new() { Width = S(220), Font = new Font("Consolas", 14f) };
    private readonly TextBox _folder = new() { Width = S(360), Text = @"C:\ProtectedData" };
    private readonly Button _connect = Primary("Connect and start protection");
    private readonly Button _back = Secondary("Back");
    private readonly Label _connectMessage = Hint("");
    private readonly Label _keepsSettings = Hint("");
    private int _consolePort = 8000;

    // update page
    private readonly Panel _updatePage = new() { Dock = DockStyle.Fill, AutoScroll = true };
    private readonly Label _updateHeadline = Words("", 13f, FontStyle.Bold);
    private readonly Label _updateText = Hint("");
    private readonly Button _updateButton = Primary("Update");
    private readonly Label _updateMessage = Hint("");
    private AgentUpdate? _update;

    // status page
    private readonly Panel _statusPage = new() { Dock = DockStyle.Fill, AutoScroll = true };
    private readonly Dot _dot = new();
    private readonly Label _headline = Words("", 15f, FontStyle.Bold);
    private readonly Label _detail = Hint("");
    private readonly Button _connectAgain = Primary("Connect again…");
    private readonly Label _serverValue = Words("");
    private readonly Label _nameValue = Words("");
    private readonly Label _contactValue = Words("");
    private readonly Label _waitingValue = Words("");
    private readonly Label _backupValue = Words("");
    private readonly RadioButton _simulation = new() { AutoSize = true, Text = "Simulation", Margin = new Padding(0, S(4), 0, 0) };
    private readonly RadioButton _active = new() { AutoSize = true, Text = "Active", Margin = new Padding(0, S(4), 0, 0) };
    private readonly ListBox _folders = new() { Width = S(400), Height = S(64), IntegralHeight = false };
    private readonly CheckBox _captureNetwork = new() { AutoSize = true, Text = "Watch network traffic for intrusions (needs admin)" };
    private readonly Button _startStop = Primary("Start protection");
    private readonly Label _busy = Hint("");
    private bool _loading;
    private bool _working;

    public MainForm(string programDir)
    {
        _dir = programDir;
        _settingsPath = Path.Combine(programDir, "appsettings.json");
        _statusPath = Path.Combine(programDir, AgentStatus.FileName);
        _service = new AgentService(programDir);

        Text = "Revenant Agent";
        Font = new Font("Segoe UI", 9.75f);
        BackColor = Color.White;
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        AutoScaleMode = AutoScaleMode.None; // S() has already scaled every size
        // Room for a vertical scrollbar, so a small screen scrolls down but never sideways.
        var height = Math.Min(S(640), Screen.PrimaryScreen!.WorkingArea.Height - S(48));
        ClientSize = new Size(ContentWidth + S(48) + SystemInformation.VerticalScrollBarWidth, height);
        try
        {
            Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        }
        catch (ArgumentException)
        {
            // no icon is cosmetic
        }

        BuildConnectPage();
        BuildUpdatePage();
        BuildStatusPage();
        _connectPage.Visible = false; // StartAsync shows the right one
        _updatePage.Visible = false;
        _statusPage.Visible = false;
        Controls.Add(_statusPage);
        Controls.Add(_updatePage);
        Controls.Add(_connectPage);
        Controls.Add(Header());

        _timer.Tick += (_, _) => RefreshStatus();
        Load += async (_, _) => await StartAsync();
    }

    // A download from before 0.2 extracted over an old install brings back the default settings (no server),
    // so the certificate alone does not mean this PC is connected.
    private bool Enrolled =>
        File.Exists(Path.Combine(_dir, "certs", "agent.pfx"))
        && !AgentSettingsFile.Read(_settingsPath).BackendUrl.Contains("://localhost", StringComparison.OrdinalIgnoreCase);

    private async Task StartAsync()
    {
        if (InsideZip(_dir))
        {
            MessageBox.Show(this,
                "This window was opened from inside the zip file.\n\nExtract the revenant-agent folder first (for example to C:\\Revenant), then open RevenantAgent.exe from there.",
                "Revenant Agent", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            Close();
            return;
        }

        if (!File.Exists(_service.AgentExe))
        {
            MessageBox.Show(this, $"Revenant.Agent.exe is missing from {_dir}. Extract the whole revenant-agent folder again.",
                "Revenant Agent", MessageBoxButtons.OK, MessageBoxIcon.Error);
            Close();
            return;
        }

        if (Enrolled)
        {
            ShowStatusPage();
        }
        else if (AgentUpdate.Find(_dir, InstalledAgent.Exe()) is { } update)
        {
            ShowUpdatePage(update);
        }
        else
        {
            await ShowConnectPageAsync(canGoBack: false);
        }
    }

    // ------------------------------------------------------------------ connect page
    private void BuildConnectPage()
    {
        var find = Secondary("Find again");
        find.Click += async (_, _) => await FindServerForConnectAsync();
        var browse = Secondary("Browse…");
        browse.Click += (_, _) => PickFolder(_folder);
        _connect.Click += async (_, _) => await ConnectAsync();
        _back.Click += (_, _) => ShowStatusPage();

        var page = Column();
        page.Controls.Add(Words("Connect this PC to your Revenant server", 13f, FontStyle.Bold));
        page.Controls.Add(Hint("On the management server, open the Revenant console, go to System → Endpoints and choose \"Enroll an endpoint\". It shows a one-time code to type below."));
        page.Controls.Add(Gap());
        page.Controls.Add(Words("Server", 9.75f, FontStyle.Bold));
        page.Controls.Add(Row(_server, find));
        page.Controls.Add(_serverHint);
        page.Controls.Add(Gap());
        page.Controls.Add(Words("One-time code", 9.75f, FontStyle.Bold));
        page.Controls.Add(_code);
        page.Controls.Add(Gap());
        page.Controls.Add(Words("Folder to protect", 9.75f, FontStyle.Bold));
        page.Controls.Add(Row(_folder, browse));
        page.Controls.Add(Hint("Every file in this folder is copied to the server, and again whenever it changes, so damaged files can be restored. You can add more folders later."));
        page.Controls.Add(_keepsSettings);
        page.Controls.Add(Gap());
        page.Controls.Add(Row(_connect, _back));
        page.Controls.Add(_connectMessage);
        _connectPage.Controls.Add(page);
    }

    private async Task ShowConnectPageAsync(bool canGoBack)
    {
        _timer.Stop();
        _back.Visible = canGoBack;
        _connectMessage.Text = "";
        SuggestWhatThisPcHad();
        _statusPage.Visible = false;
        _updatePage.Visible = false;
        _connectPage.Visible = true;
        if (_server.Text.Length == 0)
        {
            await FindServerForConnectAsync();
        }
    }

    /// <summary>A PC that was connected before is offered the folder it had, not the usual one.</summary>
    private void SuggestWhatThisPcHad()
    {
        try
        {
            var had = AgentSettingsFile.Parse(PreviousInstallation.Find(_dir, InstalledAgent.Exe())?.Settings).ProtectedFolders;
            _keepsSettings.Text = had.Length == 0
                ? ""
                : "This PC was connected before. If this server knows it, its backups go on, and all its folders and settings stay as they are.";
            if (had.Length > 0 && !had.Contains(_folder.Text, StringComparer.OrdinalIgnoreCase))
            {
                _folder.Text = had[0];
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _keepsSettings.Text = "";
        }
    }

    private async Task FindServerForConnectAsync()
    {
        _serverHint.ForeColor = Muted;
        _serverHint.Text = "Looking for the server on your network…";
        // Not enrolled yet, so there is no CA to insist on: the address is shown for the person to confirm.
        var found = await ServerDiscovery.FindAsync(expectedCaSha256: null, TimeSpan.FromSeconds(3), CancellationToken.None);
        if (found is null)
        {
            _serverHint.Text = "No server answered. Check that Revenant is running on the management server, or type the address it shows.";
            return;
        }

        _consolePort = found.ConsolePort;
        _server.Text = found.Address.ToString();
        _serverHint.ForeColor = Good;
        _serverHint.Text = $"Found the Revenant server at {found.Address}.";
    }

    private async Task ConnectAsync()
    {
        var server = ServerUrl(_server.Text, _consolePort);
        var code = _code.Text.Trim();
        var folder = _folder.Text.Trim();
        if (server is null || code.Length == 0 || folder.Length == 0)
        {
            Say(_connectMessage, "Fill in the server, the code and a folder.", Warning);
            return;
        }

        SetWorking(true, _connectMessage, "Connecting…");
        var (csr, key) = Enroller.CreateRequest();
        try
        {
            var previous = await Task.Run(() =>
            {
                Enroller.CheckThisPc(_dir, folder);
                return PreviousInstallation.Find(_dir, InstalledAgent.Exe());
            });
            EnrollResult result;
            using (var http = new HttpClient { Timeout = TimeSpan.FromSeconds(20) })
            using (var body = new StringContent(Enroller.RequestBody(code, csr, previous?.Prove(csr)), Encoding.UTF8, "application/json"))
            {
                var response = await http.PostAsync($"{server}/api/v1/enroll", body);
                var text = await response.Content.ReadAsStringAsync();
                if (!response.IsSuccessStatusCode)
                {
                    Say(_connectMessage, $"The server refused the code: {Detail(text)}. Each code works once and expires; ask for a new one.", Warning);
                    return;
                }

                result = Enroller.ParseResult(text);
            }

            Say(_connectMessage, "Connected. Installing the protection service…", Muted);
            await Task.Run(() =>
            {
                var running = _service.Status() is ServiceControllerStatus.Running or ServiceControllerStatus.StartPending;
                if (_service.Status() is not null)
                {
                    _service.Stop(); // it must not run on the old identity while the files change
                }

                _service.Lock(_dir); // before the certificate is in it
                try
                {
                    Enroller.WriteBundle(_dir, key, result, folder, previous);
                }
                catch when (running)
                {
                    _service.Start(); // the old connection counts until the new one is used
                    throw;
                }

                InstallAndStart();
            });
            ShowStatusPage();
            if (result.Reconnected)
            {
                Say(_busy, "The server knows this PC: its backups and its history go on.", Good);
            }
        }
        catch (HttpRequestException ex)
        {
            Say(_connectMessage, $"Could not reach {server}: {ex.Message}", Warning);
        }
        catch (TaskCanceledException)
        {
            Say(_connectMessage, $"{server} did not answer. Is Revenant running on the management server?", Warning);
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or System.ComponentModel.Win32Exception or System.ServiceProcess.TimeoutException)
        {
            Say(_connectMessage, ex.Message, Warning);
        }
        finally
        {
            key.Dispose();
            SetWorking(false, _connectMessage, null);
        }
    }

    /// <summary>
    /// Explorer runs a program double-clicked inside a zip from a throwaway copy under
    /// %TEMP%\Temp1_name.zip\; enrolling there would be lost when Explorer cleans it up.
    /// </summary>
    internal static bool InsideZip(string dir) =>
        dir.StartsWith(Path.GetTempPath(), StringComparison.OrdinalIgnoreCase)
        && dir.Split(Path.DirectorySeparatorChar).Any(part => part.EndsWith(".zip", StringComparison.OrdinalIgnoreCase));

    /// <summary>"192.168.1.149", "192.168.1.149:8000" or a full URL, as the console's base URL.</summary>
    internal static string? ServerUrl(string typed, int defaultPort)
    {
        var text = typed.Trim();
        if (text.Length == 0)
        {
            return null;
        }

        if (!text.Contains("://", StringComparison.Ordinal))
        {
            text = "http://" + text;
        }

        if (!Uri.TryCreate(text, UriKind.Absolute, out var uri) || uri.Host.Length == 0)
        {
            return null;
        }

        return $"{uri.Scheme}://{uri.Host}:{(uri.IsDefaultPort ? defaultPort : uri.Port)}";
    }

    // ------------------------------------------------------------------ update page
    private void BuildUpdatePage()
    {
        _updateButton.Click += async (_, _) => await UpdateAsync();
        var page = Column();
        page.Controls.Add(_updateHeadline);
        page.Controls.Add(_updateText);
        page.Controls.Add(Gap());
        page.Controls.Add(_updateButton);
        page.Controls.Add(_updateMessage);
        page.Controls.Add(Gap());
        page.Controls.Add(Link("Connect this PC anew from this folder instead…", async () => await ShowConnectPageAsync(canGoBack: false)));
        _updatePage.Controls.Add(page);
    }

    /// <summary>This folder holds only the program, and another one is protecting this PC already.</summary>
    private void ShowUpdatePage(AgentUpdate update)
    {
        _update = update;
        var (mine, theirs) = (update.NewVersion?.ToString(3) ?? "", update.InstalledVersion?.ToString(3) ?? "");
        if (update.IsNewer)
        {
            _updateHeadline.Text = "Update Revenant on this PC";
            _updateText.Text = $"This PC is protected by Revenant Agent {theirs} in {update.To}. This is version {mine}.\n\nThe update keeps the connection to the server, the protected folders and every setting. Protection stops for a few seconds.";
            _updateButton.Text = $"Update to {mine}";
        }
        else
        {
            _updateHeadline.Text = "Revenant is already on this PC";
            _updateText.Text = $"This PC is protected by Revenant Agent {theirs} in {update.To}, and this folder holds version {mine}. There is nothing to update.";
            _updateButton.Text = "Open the installed one";
        }

        _updatePage.Visible = true;
    }

    private async Task UpdateAsync()
    {
        if (_update is not { } update)
        {
            return;
        }

        SetWorking(true, _updateMessage, update.IsNewer ? "Updating…" : "");
        try
        {
            if (update.IsNewer)
            {
                await Task.Run(() => Replace(update));
            }

            Process.Start(new ProcessStartInfo(Path.Combine(update.To, "RevenantAgent.exe")) { UseShellExecute = true, WorkingDirectory = update.To });
            Close();
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception or System.ServiceProcess.TimeoutException)
        {
            Say(_updateMessage, ex.Message, Warning);
        }
        finally
        {
            SetWorking(false, _updateMessage, null);
        }
    }

    /// <summary>Whatever happens to the files, protection goes on afterwards if it was on.</summary>
    private void Replace(AgentUpdate update)
    {
        var running = _service.Status() is ServiceControllerStatus.Running or ServiceControllerStatus.StartPending;
        if (running)
        {
            _service.Stop();
        }

        try
        {
            update.ReplaceFiles();
            _service.Lock(update.To); // the new files too
        }
        finally
        {
            if (running)
            {
                _service.Start();
            }
        }
    }

    // ------------------------------------------------------------------ status page
    private void BuildStatusPage()
    {
        var page = Column();

        var headline = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0, 0, 0, S(2)) };
        headline.Controls.Add(_dot);
        headline.Controls.Add(_headline);
        page.Controls.Add(headline);
        page.Controls.Add(_detail);
        _connectAgain.Visible = false;
        _connectAgain.Click += async (_, _) => await ShowConnectPageAsync(canGoBack: true);
        page.Controls.Add(_connectAgain);
        page.Controls.Add(Gap());

        var facts = new TableLayoutPanel { AutoSize = true, ColumnCount = 2, Margin = new Padding(0) };
        facts.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, S(190)));
        facts.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        void Fact(string label, Label value)
        {
            facts.Controls.Add(Hint(label));
            facts.Controls.Add(value);
        }

        Fact("Server", _serverValue);
        Fact("This PC in the console", _nameValue);
        Fact("Last contact", _contactValue);
        Fact("Waiting to send", _waitingValue);
        _backupValue.MaximumSize = new Size(ContentWidth - S(190), 0);
        Fact("Backup of your files", _backupValue);
        page.Controls.Add(facts);
        page.Controls.Add(Gap());

        page.Controls.Add(Words("Response mode", 9.75f, FontStyle.Bold));
        page.Controls.Add(_simulation);
        page.Controls.Add(Indented(Hint("Reports threats and logs what it would do. Changes nothing on this PC.")));
        page.Controls.Add(_active);
        page.Controls.Add(Indented(Hint("Carries out the server's signed commands: stops a program, quarantines a file, cuts this PC off the network (except for the server) and restores damaged files.")));
        _simulation.CheckedChanged += (_, _) => { if (_simulation.Checked) { ChangeMode(sandbox: true); } };
        _active.CheckedChanged += (_, _) => { if (_active.Checked) { ChangeMode(sandbox: false); } };
        page.Controls.Add(Gap());

        page.Controls.Add(Words("Protected folders", 9.75f, FontStyle.Bold));
        var add = Secondary("Add…");
        add.Click += (_, _) => ChangeFolders(add: true);
        var remove = Secondary("Remove");
        remove.Click += (_, _) => ChangeFolders(add: false);
        var folderButtons = new FlowLayoutPanel { AutoSize = true, FlowDirection = FlowDirection.TopDown, Margin = new Padding(S(6), 0, 0, 0) };
        folderButtons.Controls.Add(add);
        folderButtons.Controls.Add(remove);
        page.Controls.Add(Row(_folders, folderButtons));
        page.Controls.Add(Gap());

        page.Controls.Add(Words("Network", 9.75f, FontStyle.Bold));
        page.Controls.Add(_captureNetwork);
        page.Controls.Add(Indented(Hint("Classifies this PC's own connections (port scans, floods, intrusions) with the network model. In Active mode a detected attack blocks the source and can isolate this PC.")));
        _captureNetwork.CheckedChanged += (_, _) => ChangeCaptureNetwork(_captureNetwork.Checked);
        page.Controls.Add(Gap());

        _startStop.Click += async (_, _) => await StartStopAsync();
        var console = Secondary("Open console");
        console.Click += (_, _) => OpenConsole();
        var find = Secondary("Find server");
        find.Click += async (_, _) => await FindServerAgainAsync();
        page.Controls.Add(Row(_startStop, console, find));
        page.Controls.Add(Row(
            Link("Open the agent's log", OpenLog),
            Link("Connect to a different server…", async () => await ShowConnectPageAsync(canGoBack: true))));
        page.Controls.Add(_busy);
        _statusPage.Controls.Add(page);
    }

    private void ShowStatusPage()
    {
        _connectPage.Visible = false;
        _updatePage.Visible = false;
        _statusPage.Visible = true;
        _loading = true;
        var settings = AgentSettingsFile.Read(_settingsPath);
        _simulation.Checked = settings.SandboxMode;
        _active.Checked = !settings.SandboxMode;
        _captureNetwork.Checked = settings.CaptureNetwork;
        _folders.Items.Clear();
        foreach (var folder in settings.ProtectedFolders)
        {
            _folders.Items.Add(folder);
        }

        _nameValue.Text = CommonName() ?? "—";
        _loading = false;
        RefreshStatus();
        _timer.Start();
    }

    private void RefreshStatus()
    {
        var service = _service.Status();
        var status = AgentStatus.Read(_statusPath);
        var fresh = status is not null && DateTimeOffset.UtcNow - status.UpdatedUtc < TimeSpan.FromSeconds(60);
        var settings = AgentSettingsFile.Read(_settingsPath);
        var host = Uri.TryCreate(status?.BackendUrl ?? settings.BackendUrl, UriKind.Absolute, out var api) ? api.Host : "—";
        var mode = settings.SandboxMode
            ? "Simulation mode: threats are reported to the server; nothing on this PC is changed."
            : "Active mode: the server's signed commands are carried out on this PC.";

        var running = service is ServiceControllerStatus.Running;
        var refused = running && fresh && status!.Refused is not null;
        _connectAgain.Visible = refused;
        _startStop.Text = running || service is ServiceControllerStatus.StartPending ? "Stop protection" : "Start protection";
        if (service is null)
        {
            Headline(Off, "Protection is not running", "Press Start protection: the agent then runs in the background and starts with Windows.");
        }
        else if (service is ServiceControllerStatus.Stopped or ServiceControllerStatus.StopPending)
        {
            Headline(Off, "Protection is stopped", "Nothing on this PC is being watched or backed up. Press Start protection.");
        }
        else if (!fresh)
        {
            Headline(Warning, "Starting…", "The agent is starting up.");
        }
        else if (refused)
        {
            Headline(Warning, "Not protected: the server does not accept this PC",
                $"{status!.Refused}\n\nChanged files are not backed up any more and no attack is stopped, until this PC is connected again with a code from the management server (System → Endpoints). What happens until then is kept on this PC and reported afterwards.");
        }
        else if (status!.Connected && status.IncomingHidden)
        {
            Headline(Warning, "Files protected, but network attacks go unseen",
                "A firewall on this PC hides incoming connections from Revenant. If you use a firewall other than the one in Windows, or an antivirus with its own, let Revenant.Agent.exe receive connections there.");
        }
        else if (status.Connected)
        {
            Headline(Good, "Protected", $"Connected to the server at {host}. {mode}");
        }
        else
        {
            var why = string.Join(" ", new[] { status.LastError, status.Note }.Where(s => !string.IsNullOrEmpty(s)));
            Headline(Warning, "Not connected to the server",
                $"{why} Files are still watched; reports are kept on this PC and sent when the server is back.".Trim());
        }

        _serverValue.Text = host;
        _contactValue.Text = status?.LastContactUtc is { } contact ? Ago(contact) : "never";
        _waitingValue.Text = status is null ? "—" : status.WaitingBatches == 1 ? "1 report" : $"{status.WaitingBatches} reports";
        _backupValue.Text = status?.Backup?.Describe() ?? "—";
    }

    private void Headline(Color color, string headline, string detail)
    {
        _dot.Color = color;
        _headline.Text = headline;
        _detail.Text = detail;
    }

    private async Task StartStopAsync()
    {
        var running = _service.Status() is ServiceControllerStatus.Running or ServiceControllerStatus.StartPending;
        await Work(running ? "Stopping…" : "Starting…", () =>
        {
            if (running)
            {
                _service.Stop();
            }
            else
            {
                InstallAndStart();
            }
        });
    }

    /// <summary>Install (or re-point) the service to this folder, retire hand-started copies, start it.</summary>
    private void InstallAndStart()
    {
        if (_service.NeedsInstall())
        {
            _service.Install();
            if (_service.Weakness is { } weakness)
            {
                Invoke(() => MessageBox.Show(this, weakness, "Revenant Agent", MessageBoxButtons.OK, MessageBoxIcon.Warning));
            }
        }

        var strays = AgentService.AgentsInWindows();
        if (strays.Count > 0)
        {
            var close = Invoke(() => MessageBox.Show(this,
                "The agent is also running in a terminal window. Close that copy now? The service replaces it; two copies would report everything twice.",
                "Revenant Agent", MessageBoxButtons.YesNo, MessageBoxIcon.Question));
            if (close == DialogResult.Yes)
            {
                foreach (var stray in strays)
                {
                    try
                    {
                        stray.Kill();
                        stray.WaitForExit(5000);
                    }
                    catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
                    {
                        // already gone
                    }
                }
            }
        }

        _service.Start();
    }

    private void ChangeMode(bool sandbox)
    {
        if (_loading || AgentSettingsFile.Read(_settingsPath).SandboxMode == sandbox)
        {
            return;
        }

        if (!sandbox && MessageBox.Show(this,
                "In Active mode Revenant carries out the server's commands on this PC: it can stop programs, move files to quarantine, cut this PC off the network (except for the server) and restore damaged files.\n\nEvery command is signed by the server and checked here first.\n\nTurn Active mode on?",
                "Revenant Agent", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
        {
            _loading = true;
            _simulation.Checked = true;
            _loading = false;
            return;
        }

        _ = Work("Applying the new mode…", () =>
        {
            AgentSettingsFile.SetSandboxMode(_settingsPath, sandbox);
            _service.Restart();
        });
    }

    private void ChangeCaptureNetwork(bool capture)
    {
        if (_loading || AgentSettingsFile.Read(_settingsPath).CaptureNetwork == capture)
        {
            return;
        }

        _ = Work(capture ? "Turning on network monitoring…" : "Turning off network monitoring…", () =>
        {
            AgentSettingsFile.SetCaptureNetwork(_settingsPath, capture);
            _service.Restart();
        });
    }

    private void ChangeFolders(bool add)
    {
        if (add)
        {
            using var dialog = new FolderBrowserDialog { Description = "Choose a folder to protect", UseDescriptionForTitle = true };
            if (dialog.ShowDialog(this) != DialogResult.OK || _folders.Items.Contains(dialog.SelectedPath))
            {
                return;
            }

            _folders.Items.Add(dialog.SelectedPath);
        }
        else if (_folders.SelectedItem is { } selected)
        {
            _folders.Items.Remove(selected);
        }
        else
        {
            return;
        }

        var folders = _folders.Items.Cast<string>().ToList();
        _ = Work("Saving the folders…", () =>
        {
            AgentSettingsFile.SetProtectedFolders(_settingsPath, folders);
            _service.Restart();
        });
    }

    private async Task FindServerAgainAsync()
    {
        var ca = ServerDiscovery.CaFingerprint(Path.Combine(_dir, "certs", "ca.crt"));
        if (ca is null)
        {
            Say(_busy, "This PC has no CA certificate; use Connect again… with a new code.", Warning);
            return;
        }

        Say(_busy, "Looking for the server on your network…", Muted);
        var found = await ServerDiscovery.FindAsync(ca, TimeSpan.FromSeconds(3), CancellationToken.None);
        if (found is null)
        {
            Say(_busy, "No answer from this PC's server. Check that Revenant is running on the management server and both are on the same network.", Warning);
            return;
        }

        await Work($"Found the server at {found.Address}. Switching to it…", () =>
        {
            AgentSettingsFile.SetServer(_settingsPath, found.BackendUrl, found.VaultUrl);
            _service.Restart();
        });
        Say(_busy, $"Using the server at {found.Address}.", Good);
    }

    private void OpenConsole()
    {
        var url = AgentStatus.Read(_statusPath)?.ConsoleUrl;
        if (url is null && Uri.TryCreate(AgentSettingsFile.Read(_settingsPath).BackendUrl, UriKind.Absolute, out var api))
        {
            url = $"http://{api.Host}:8000";
        }

        if (url is not null)
        {
            Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
        }
    }

    private void OpenLog()
    {
        var log = Path.Combine(_dir, "logs", "agent.log");
        Process.Start(new ProcessStartInfo(File.Exists(log) ? log : _dir) { UseShellExecute = true });
    }

    private string? CommonName()
    {
        try
        {
            using var cert = new X509Certificate2(Path.Combine(_dir, "certs", "agent.pfx"), "", X509KeyStorageFlags.EphemeralKeySet);
            return cert.GetNameInfo(X509NameType.SimpleName, forIssuer: false);
        }
        catch (Exception ex) when (ex is IOException or System.Security.Cryptography.CryptographicException)
        {
            return null;
        }
    }

    /// <summary>Run a slow step off the UI thread, with the buttons disabled and a message showing.</summary>
    private async Task Work(string message, Action action)
    {
        if (_working)
        {
            return;
        }

        SetWorking(true, _busy, message);
        try
        {
            await Task.Run(action);
            Say(_busy, "", Muted);
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception or System.ServiceProcess.TimeoutException)
        {
            Say(_busy, ex.Message, Warning);
        }
        finally
        {
            SetWorking(false, _busy, null);
            RefreshStatus();
        }
    }

    private void SetWorking(bool working, Label where, string? message)
    {
        _working = working;
        UseWaitCursor = working;
        foreach (var control in Descendants(this).Where(c => c is ButtonBase or LinkLabel))
        {
            control.Enabled = !working;
        }

        if (message is not null)
        {
            Say(where, message, Muted);
        }
    }

    // ------------------------------------------------------------------ layout helpers
    private Control Header()
    {
        var header = new Panel { Dock = DockStyle.Top, Height = S(64), BackColor = Ground };
        var mark = new PictureBox { Size = new Size(S(44), S(44)), SizeMode = PictureBoxSizeMode.Zoom, Location = new Point(S(20), S(10)) };
        using (var stream = typeof(MainForm).Assembly.GetManifestResourceStream("mark.png"))
        {
            if (stream is not null)
            {
                mark.Image = Image.FromStream(stream);
            }
        }

        var title = new Label { Text = "REVENANT", ForeColor = Color.White, Font = new Font("Segoe UI", 15f, FontStyle.Bold), AutoSize = true, Location = new Point(S(74), S(6)) };
        var subtitle = new Label { Text = "Protection agent for this PC", ForeColor = Color.FromArgb(0x9f, 0xb3, 0xc1), AutoSize = true, Location = new Point(S(76), S(36)) };
        header.Controls.AddRange([mark, title, subtitle]);
        return header;
    }

    private static FlowLayoutPanel Column() => new()
    {
        FlowDirection = FlowDirection.TopDown,
        WrapContents = false,
        AutoSize = true,
        Padding = new Padding(S(24), S(16), S(24), S(16)),
        Location = new Point(0, 0),
    };

    private static FlowLayoutPanel Row(params Control[] controls)
    {
        var row = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0, S(2), 0, S(2)) };
        row.Controls.AddRange(controls);
        return row;
    }

    private static Label Words(string text, float size = 9.75f, FontStyle style = FontStyle.Regular) => new()
    {
        Text = text,
        AutoSize = true,
        MaximumSize = new Size(ContentWidth, 0),
        Font = new Font("Segoe UI", size, style),
        ForeColor = Color.FromArgb(0x1b, 0x23, 0x2a),
        Margin = new Padding(0, S(2), 0, S(2)),
    };

    private static Label Hint(string text)
    {
        var label = Words(text);
        label.ForeColor = Muted;
        return label;
    }

    /// <summary>A hint under a radio button, lined up with the button's text.</summary>
    private static Label Indented(Label label)
    {
        label.Margin = new Padding(S(18), 0, 0, S(4));
        label.MaximumSize = new Size(ContentWidth - S(18), 0);
        return label;
    }

    private static Control Gap() => new Panel { Height = S(8), Width = 1, Margin = new Padding(0) };

    private static LinkLabel Link(string text, Action onClick)
    {
        var link = new LinkLabel
        {
            Text = text,
            AutoSize = true,
            LinkColor = Accent,
            ActiveLinkColor = Accent,
            Margin = new Padding(0, S(6), S(18), S(2)),
        };
        link.LinkClicked += (_, _) => onClick();
        return link;
    }

    private static Button Primary(string text) => new()
    {
        Text = text,
        AutoSize = true,
        Padding = new Padding(S(10), S(4), S(10), S(4)),
        BackColor = Accent,
        ForeColor = Color.White,
        FlatStyle = FlatStyle.Flat,
        FlatAppearance = { BorderSize = 0 },
        Font = new Font("Segoe UI", 9.75f, FontStyle.Bold),
        Margin = new Padding(0, S(4), S(8), S(4)),
    };

    private static Button Secondary(string text) => new()
    {
        Text = text,
        AutoSize = true,
        Padding = new Padding(S(8), S(3), S(8), S(3)),
        Margin = new Padding(0, S(4), S(8), S(4)),
    };

    private static int S(int pixels) => (int)Math.Round(pixels * ScreenScale);

    private static float MeasureScreenScale()
    {
        using var screen = Graphics.FromHwnd(IntPtr.Zero);
        return Math.Max(1f, screen.DpiX / 96f);
    }

    private static void Say(Label label, string text, Color color)
    {
        label.ForeColor = color;
        label.Text = text;
    }

    private static void PickFolder(TextBox target)
    {
        using var dialog = new FolderBrowserDialog { Description = "Choose a folder to protect", UseDescriptionForTitle = true };
        if (dialog.ShowDialog() == DialogResult.OK)
        {
            target.Text = dialog.SelectedPath;
        }
    }

    private static string Ago(DateTimeOffset when)
    {
        var age = DateTimeOffset.UtcNow - when;
        return age.TotalSeconds < 10 ? "just now"
            : age.TotalMinutes < 1 ? $"{(int)age.TotalSeconds} seconds ago"
            : age.TotalHours < 1 ? $"{(int)age.TotalMinutes} min ago"
            : when.ToLocalTime().ToString("g");
    }

    private static string Detail(string body)
    {
        try
        {
            using var doc = JsonDocument.Parse(body);
            return doc.RootElement.TryGetProperty("detail", out var detail) ? detail.ToString() : body;
        }
        catch (JsonException)
        {
            return body.Length > 200 ? body[..200] : body;
        }
    }

    private static IEnumerable<Control> Descendants(Control root)
    {
        foreach (Control child in root.Controls)
        {
            yield return child;
            foreach (var grandchild in Descendants(child))
            {
                yield return grandchild;
            }
        }
    }

    /// <summary>The status light.</summary>
    private sealed class Dot : Control
    {
        private Color _color = Off;

        public Dot()
        {
            Size = new Size(S(18), S(18));
            Margin = new Padding(0, S(9), S(8), 0);
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint, true);
        }

        public Color Color
        {
            get => _color;
            set
            {
                _color = value;
                Invalidate();
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            e.Graphics.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
            using var brush = new SolidBrush(_color);
            e.Graphics.FillEllipse(brush, 1, 1, Width - 3, Height - 3);
        }
    }
}
