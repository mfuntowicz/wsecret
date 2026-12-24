using System.ComponentModel;
using System.IO;

using Microsoft.UI.Input;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;

using Windows.ApplicationModel;
using Windows.Graphics;
using Windows.Storage;
using Windows.System;
using Windows.UI.Core;

using WinRT.Interop;

namespace WSecret;

/// <summary>
/// Quick Access shell window and controller. Owns the broker channel, the
/// native hosts (message window, global hotkey, tray) and all view state
/// transitions. SECURITY CONTRACT: this class holds metadata only — secret
/// values, TOTP seeds and codes live and die inside the broker process. Two
/// accepted weakenings (user-approved, documented in threat-model): the
/// lock-screen passphrase briefly exists here (PasswordBox string plus UTF-8
/// bytes crossing the private pipe for unlock mode 2), and one stored "url"
/// value crosses here for favicon fetch and URL open.
///
/// Stale-response rejection is enforced at three layers:
/// 1. BrokerClient drops responses whose generation is not the last known one;
/// 2. list/code updates apply only when <see cref="_listEpoch"/> is unchanged;
/// 3. detail updates apply only when <see cref="_selectionEpoch"/> is unchanged
///    and the shell is still unlocked.
/// </summary>
public sealed partial class MainWindow : Window, IShellActions
{
    private const string HotkeySettingsKey = "Hotkey";
    private const string FaviconSettingsKey = "FetchFavicons";
    private const string StartupTaskId = "WSecretStartup";
    private const double MinWidthDip = 500;
    private const double MinHeightDip = 460;
    private const int InitialWidthDip = 580;
    private const int InitialHeightDip = 560;
    private const int MaxCodeEntries = 50;
    private const string ChannelLostErrorTitle = "Broker channel lost";

    private readonly CancellationTokenSource _lifetime = new();
    private readonly SemaphoreSlim _brokerGate = new(1, 1);
    private CancellationTokenSource? _enrollment;
    private CancellationTokenSource? _unlocking;
    // UI-thread revocation takes effect before waiting for a broker response.
    private long _accessEpoch;
    private bool _shortcutPending;
    private bool _awaitingSelection;
    private readonly DispatcherTimer _codeTicker;
    private readonly DispatcherTimer _searchDebounce;

    private BrokerClient? _broker;
    private ShellMessageWindow? _messages;
    private HotkeyRegistration? _hotkeys;
    private TrayIcon? _tray;

    private long _listEpoch;
    private long _selectionEpoch;
    private bool _showingTools;
    private string? _resultsQuery;
    // Populated only from a complete, unfiltered list for this unlock. Never cache values.
    private List<EntryItem>? _nameIndex;
    private MenuFlyout? _codeChooser;
    private bool _loaded;
    private bool _initializing = true;
    private bool _syncingView;
    private bool _codesRefreshRunning;
    private bool _exiting;
    private bool _syncingGroupSelection;
    private int _passphraseUnlockRunning;
    private readonly DispatcherTimer _logoDebounce;
    private (int First, int Last) _logoRange = (-1, -1);
    private GroupLogoService? _logos;

    public MainWindow()
    {
        VM = new ShellViewModel(this);
        InitializeComponent();

        // WinUI desktop does not guarantee an async SynchronizationContext.
        // Broker continuations update XAML and must resume on this dispatcher.
        SynchronizationContext.SetSynchronizationContext(
            new Microsoft.UI.Dispatching.DispatcherQueueSynchronizationContext(DispatcherQueue));

        // Not settable in XAML (WMC0612: the XBF generator has no schema for this
        // property on Window), so it is applied here as early as the XAML attribute was.
        ExtendsContentIntoTitleBar = true;

        _codeTicker = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _codeTicker.Tick += CodeTicker_Tick;
        _searchDebounce = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(100) };
        _searchDebounce.Tick += SearchDebounce_Tick;
        _logoDebounce = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(120) };
        _logoDebounce.Tick += LoadVisibleLogos;
        GroupsList.LayoutUpdated += GroupsList_LayoutUpdated;

        VM.PropertyChanged += VM_PropertyChanged;
        RootGrid.PreviewKeyDown += Palette_PreviewKeyDown;
        RootGrid.Loaded += RootGrid_Loaded;
    }

    public ShellViewModel VM { get; }

    // ---- window lifecycle ------------------------------------------------

    private void RootGrid_Loaded(object sender, RoutedEventArgs e)
    {
        if (_loaded)
        {
            return;
        }

        _loaded = true;

        SetTitleBar(DragRegion);

        IntPtr hwnd = WindowNative.GetWindowHandle(this);
        double scale = Native.GetDpiForWindow(hwnd) / 96.0;
        RectInt32 work = DisplayArea.GetFromWindowId(AppWindow.Id, DisplayAreaFallback.Primary).WorkArea;
        SizeInt32 size = new(Math.Min(work.Width, (int)(InitialWidthDip * scale)),
            Math.Min(work.Height, (int)(InitialHeightDip * scale)));
        AppWindow.MoveAndResize(new RectInt32(work.X + (work.Width - size.Width) / 2,
            work.Y + (work.Height - size.Height) / 2, size.Width, size.Height));
        UpdateCaptionInset();
        RootGrid.XamlRoot.Changed += (_, _) => UpdateCaptionInset();
        AppWindow.Changed += AppWindow_Changed;
        AppWindow.Closing += AppWindow_Closing;

        // Native hosts: one message-only window feeds both WM_HOTKEY and tray
        // callbacks on the UI thread.
        _messages = new ShellMessageWindow();
        _messages.HotkeyPressed += OnHotkeyPressed;
        _hotkeys = new HotkeyRegistration(_messages.Handle);
        try
        {
            _tray = new TrayIcon(_messages, "WSecret Quick Access", () => VM.LaunchAtSignIn, () => VM.IsUnlocked || VM.IsBusy);
            _tray.ShowRequested += () => DispatcherQueue.TryEnqueue(ShowShellSafe);
            _tray.LockRequested += () => DispatcherQueue.TryEnqueue(() => _ = LockAsync());
            _tray.ToggleStartupRequested += () => DispatcherQueue.TryEnqueue(() => _ = SetLaunchAtSignInAsync(!VM.LaunchAtSignIn));
            _tray.ExitRequested += () => DispatcherQueue.TryEnqueue(ExitApplication);
        }
        catch (Win32Exception ex)
        {
            VM.ShowError("Tray icon", ex.Message + " The window remains available normally.", warning: true);
        }

        foreach ((string label, uint _) in HotkeyChoice.KnownKeys)
        {
            HotkeyKeyBox.Items.Add(label);
        }

        HotkeyChoice choice = LoadHotkeySetting();
        HotkeyCtrl.IsChecked = choice.Control;
        HotkeyAlt.IsChecked = choice.Alt;
        HotkeyShift.IsChecked = choice.Shift;
        HotkeyWin.IsChecked = choice.Win;
        HotkeyKeyBox.SelectedIndex = IndexOfKey(choice.VirtualKey);
        RegisterHotkeyFromUi(save: false);

        ClearClipboardSwitch.IsOn = VM.ClearClipboardOnLock;
        VM.FetchFavicons = LoadFaviconSetting();
        FaviconSwitch.IsOn = VM.FetchFavicons;
        _ = LoadStartupStateAsync();

        _syncingView = true;
        ViewSelector.SelectedItem = DetailsTab;
        SetPanelVisibility(ShellView.Details);
        _syncingView = false;

        EditorActionBox.SelectedIndex = (int)WriteAction.NewRandom;
        StorePathText.Text = "Store: " + ResolveStorePath();
        ApplyStateChrome();

        _initializing = false;

        _ = StartBrokerAsync();
    }

    private void UpdateCaptionInset()
    {
        double scale = RootGrid.XamlRoot.RasterizationScale;
        CaptionInset.Width = AppWindow.TitleBar.RightInset / scale;
    }

    private void AppWindow_Changed(AppWindow sender, AppWindowChangedEventArgs args)
    {
        if (!args.DidSizeChange)
        {
            return;
        }

        IntPtr hwnd = WindowNative.GetWindowHandle(this);
        double scale = Native.GetDpiForWindow(hwnd) / 96.0;
        int minWidth = (int)(MinWidthDip * scale);
        int minHeight = (int)(MinHeightDip * scale);
        SizeInt32 size = sender.Size;
        if (size.Width < minWidth || size.Height < minHeight)
        {
            RectInt32 work = DisplayArea.GetFromWindowId(sender.Id, DisplayAreaFallback.Primary).WorkArea;
            int width = Math.Max(size.Width, Math.Min(work.Width, minWidth));
            int height = Math.Max(size.Height, Math.Min(work.Height, minHeight));
            if (width != size.Width || height != size.Height) sender.Resize(new SizeInt32(width, height));
        }
    }

    private void AppWindow_Closing(AppWindow sender, AppWindowClosingEventArgs args)
    {
        if (_exiting)
        {
            return;
        }

        // Close hides to the tray; only the tray Exit command terminates.
        args.Cancel = true;
        HideToTray();
    }

    /// <summary>Foregrounds the window (launch activation, hotkey, tray, redirect).</summary>
    internal void ShowFromAnywhere()
    {
        AppWindow.Show();
        IntPtr hwnd = WindowNative.GetWindowHandle(this);
        Native.ShowWindow(hwnd, Native.SW_RESTORE);
        Native.SetActiveWindow(hwnd);
        Native.SetForegroundWindow(hwnd);
        DispatcherQueue.TryEnqueue(() =>
        {
            ShowSearch();
            if (VM.IsUnlocked) SearchBox.SelectAll();
        });
    }

    private void ShowSearch()
    {
        if (!VM.IsUnlocked) return;
        Interlocked.Increment(ref _selectionEpoch);
        _codeChooser?.Hide();
        PaletteFeedback.Visibility = Visibility.Collapsed;
        SettingsButton.Flyout?.Hide();
        _showingTools = false;
        ApplyWorkspace();
        SearchBox.Focus(FocusState.Programmatic);
    }

    private void ShowShellSafe() => App.ShowShell();

    private void HideToTray(bool afterCopy = false)
    {
        // Tray and redirected launches must not be a route back into a warm
        // session. The just-published copy still needs its normal paste window.
        _ = RevokeSessionAsync(forShortcut: false, clearClipboard: !afterCopy && VM.ClearClipboardOnLock);
        AppWindow.Hide();
    }

    private async void ExitApplication()
    {
        if (_exiting)
        {
            return;
        }

        _exiting = true;
        _codeTicker.Stop();
        _searchDebounce.Stop();
        CancelLogoLoads();
        _lifetime.Cancel();

        BrokerClient? broker = _broker;
        _broker = null;
        if (broker is not null)
        {
            try
            {
                await broker.DisposeAsync();
            }
            catch (Exception)
            {
                // Teardown is best effort; pipe EOF locks and wipes the broker.
            }
        }

        _tray?.Dispose();
        _hotkeys?.Dispose();
        _messages?.Dispose();
        Application.Current.Exit();
    }

    // ---- broker orchestration -------------------------------------------

    private static string ResolveBrokerPath()
    {
        string baseDir;
        try
        {
            baseDir = Package.Current.InstalledLocation.Path;
        }
        catch (Exception)
        {
            baseDir = AppContext.BaseDirectory;
        }

        return Path.Combine(baseDir, "wsecret-broker.exe");
    }

    /// <summary>
    /// Mirrors the broker's store resolution (wsecret-cli/upstream s_set_path):
    /// --store (broker arg), else nonempty %SECRET_STORE%, else %HOME%\.secret,
    /// else %USERPROFILE%\.secret, else \.secret. Display only — the broker is
    /// authoritative and exits 2 at startup for paths outside 2..=1023 bytes.
    /// </summary>
    private static string ResolveStorePath()
    {
        string? env = Environment.GetEnvironmentVariable("SECRET_STORE");
        if (!string.IsNullOrEmpty(env))
        {
            return env;
        }

        string? home = Environment.GetEnvironmentVariable("HOME");
        if (!string.IsNullOrEmpty(home))
        {
            return Path.Combine(home, ".secret");
        }

        string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return string.IsNullOrEmpty(profile)
            ? Path.DirectorySeparatorChar + ".secret"
            : Path.Combine(profile, ".secret");
    }

    private async Task StartBrokerAsync()
    {
        await _brokerGate.WaitAsync(_lifetime.Token);
        try
        {
            await StartBrokerCoreAsync();
        }
        finally
        {
            _brokerGate.Release();
        }
    }

    private async Task StartBrokerCoreAsync()
    {
        VM.ClearError();
        VM.StatusText = "Starting broker…";
        Interlocked.Increment(ref _listEpoch);
        Interlocked.Increment(ref _selectionEpoch);
        VM.BrokerConnected = false;
        ApplyLifecycle(BrokerLifecycle.Locked, VM.Hello, null);
        try
        {
            BrokerClient? old = _broker;
            _broker = null;
            if (old is not null)
            {
                await old.DisposeAsync();
            }
        }
        catch (Exception)
        {
        }

        try
        {
            BrokerClient broker = await BrokerClient.StartAsync(ResolveBrokerPath(), ResolveStorePath(), _lifetime.Token);
            _broker = broker;
            broker.Disconnected += () => DispatcherQueue.TryEnqueue(() =>
                _ = HandleChannelLostAsync(new IOException("The secure broker stopped."), broker));
            VM.BrokerConnected = true;
            VM.StatusText = "Broker started; refreshing state…";

            HelloInfo hello = await broker.HelloAsync(_lifetime.Token);
            if (!ReferenceEquals(_broker, broker) || !VM.BrokerConnected)
            {
                return;
            }
            if (hello.Lifecycle != BrokerLifecycle.Locked)
                throw new BrokerProtocolException("A new broker must start locked.");
            VM.ApplyBrokerState(hello.Lifecycle, hello.Hello, hello.Caps);
            VM.StatusText = "Broker connected.";
        }
        catch (BrokerLaunchException ex)
        {
            VM.BrokerConnected = false;
            ApplyLifecycle(BrokerLifecycle.Locked, VM.Hello, null);
            VM.StatusText = "Broker unavailable.";
            VM.ShowBrokerError("Broker unavailable", ex.Message);
        }
        catch (BrokerRequestException ex)
        {
            VM.BrokerConnected = false;
            ApplyLifecycle(BrokerLifecycle.Locked, VM.Hello, null);
            VM.StatusText = "Broker unavailable.";
            VM.ShowBrokerError("Broker unavailable", ex.Message);
        }
        catch (OperationCanceledException)
        {
            if (!_lifetime.IsCancellationRequested)
            {
                VM.BrokerConnected = false;
                ApplyLifecycle(BrokerLifecycle.Locked, VM.Hello, null);
                VM.StatusText = "Broker unavailable.";
                VM.ShowBrokerError("Broker unavailable", "The broker did not start in time.");
            }
        }
        catch (IOException ex)
        {
            await HandleChannelLostAsync(ex);
        }
        catch (Exception ex)
        {
            VM.BrokerConnected = false;
            ApplyLifecycle(BrokerLifecycle.Locked, VM.Hello, null);
            VM.StatusText = "Broker unavailable.";
            VM.ShowBrokerError("Broker unavailable", ex.GetType().Name + ": " + ex.Message);
        }
    }

    private bool IsCurrentAccess(long epoch) => !_exiting && epoch == _accessEpoch;

    // An unsolicited "Unlocked" status is never authority to display a vault.
    // Only the acknowledged unlock of this epoch may request that transition.
    private async Task<bool> RefreshLifecycleAsync(BrokerClient broker, long epoch, BrokerLifecycle expected)
    {
        if (!IsCurrentAccess(epoch) || !IsCurrentBroker(broker)) return false;
        try
        {
            PingInfo ping = await broker.PingAsync(_lifetime.Token);
            if (!IsCurrentAccess(epoch) || !IsCurrentBroker(broker)) return false;
            if (ping.Lifecycle != expected || ping.Generation != broker.Generation)
                throw new BrokerProtocolException("Unexpected broker state after authentication.");
            ApplyLifecycle(ping.Lifecycle, ping.Hello, null);
            return true;
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or BrokerRequestException or BrokerProtocolException)
        {
            await DiscardSessionAsync(broker, ex);
            return false;
        }
    }

    private async Task DiscardSessionAsync(BrokerClient broker, Exception error)
    {
        if (!ReferenceEquals(broker, _broker)) return;
        await HandleChannelLostAsync(error, broker);
        _broker = null;
        await broker.DisposeAsync();
    }

    private void ApplyLifecycle(BrokerLifecycle lifecycle, HelloState hello, BrokerCaps? caps)
    {
        if (VM.State != lifecycle)
        {
            // Any lifecycle transition invalidates everything in flight.
            Interlocked.Increment(ref _listEpoch);
            Interlocked.Increment(ref _selectionEpoch);
        }

        VM.ApplyBrokerState(lifecycle, hello, caps);
        if (lifecycle is BrokerLifecycle.Locking or BrokerLifecycle.Locked)
        {
            _awaitingSelection = false;
            VM.ResetForLock();
            CancelLogoLoads();
            _nameIndex = null;
            _searchDebounce.Stop();
            SearchBox.Text = EditorNameBox.Text = EditorNewNameBox.Text = EditorSubkeysBox.Text = string.Empty;
            VM.SearchText = VM.EditorNameText = VM.EditorNewNameText = VM.EditorSubkeysText = string.Empty;
            _resultsQuery = null;
        }
    }

    private async Task HandleChannelLostAsync(Exception ex, BrokerClient? expected = null)
    {
        if (expected is not null && !ReferenceEquals(_broker, expected))
        {
            return; // A superseded broker must not disconnect its replacement.
        }

        // A healthy broker error (or a timeout that closed the channel) is
        // more useful than the generic disconnected banner; keep it and append
        // the reconnect note instead of overwriting it.
        bool preserveSpecific = VM.ErrorOpen && VM.ErrorIsBroker && VM.ErrorTitle != ChannelLostErrorTitle;
        VM.BrokerConnected = false;
        ApplyLifecycle(BrokerLifecycle.Locked, VM.Hello, null);
        ResetPassphraseUi();
        VM.StatusText = "Broker disconnected. Unlocking starts a new broker session.";
        if (preserveSpecific)
        {
            if (!VM.ErrorText.Contains("unlocking starts a new broker session.", StringComparison.OrdinalIgnoreCase))
            {
                VM.ShowBrokerError(
                    VM.ErrorTitle,
                    VM.ErrorText + " The broker channel closed; unlocking starts a new broker session.",
                    VM.ErrorIsWarning);
            }
        }
        else
        {
            VM.ShowBrokerError(
                ChannelLostErrorTitle,
                "The broker connection closed. Unlocking starts a new broker session.");
        }
        await Task.CompletedTask;
    }

    // ---- IShellActions ---------------------------------------------------

    /// <summary>
    /// Returns the connected broker, auto-starting one when
    /// <see cref="_broker"/> is null or disconnected. MUST be called under
    /// <see cref="_brokerGate"/>: it calls <see cref="StartBrokerCoreAsync"/>
    /// directly because <see cref="StartBrokerAsync"/> would re-enter the gate.
    /// </summary>
    private async Task<BrokerClient?> EnsureBrokerCoreAsync()
    {
        if (_broker is { } broker && VM.BrokerConnected)
        {
            return broker;
        }

        await StartBrokerCoreAsync();
        return VM.BrokerConnected ? _broker : null;
    }

    public async Task UnlockAsync(bool withHello)
    {
        if (!VM.IsLocked || _shortcutPending) return;
        long epoch = _accessEpoch;
        await _brokerGate.WaitAsync(_lifetime.Token);
        try
        {
            await UnlockCoreAsync(epoch, withHello);
        }
        finally
        {
            _brokerGate.Release();
        }
    }

    private bool IsCurrentBroker(BrokerClient broker) => ReferenceEquals(_broker, broker) && VM.BrokerConnected;

    // All three unlock modes share the lifecycle, including recovery after a
    // cancelled prompt. Only the in-window mode can request confirmation.
    private async Task UnlockCoreAsync(long epoch, bool withHello, byte[]? passphrase = null, byte[]? confirm = null)
    {
        if (!IsCurrentAccess(epoch) || !VM.IsLocked) return;
        BrokerClient? broker = await EnsureBrokerCoreAsync();
        if (broker is null || !IsCurrentAccess(epoch) || !VM.IsLocked) return;

        // A newly started broker may not have the binding the button was
        // enabled for. Never prompt for a missing or damaged credential.
        if (withHello && (!VM.HelloAvailable || VM.Hello != HelloState.Enrolled))
        {
            VM.StatusText = _shortcutPending ? "The global shortcut requires Windows Hello." : VM.HelloStateText;
            return;
        }

        VM.ClearError();
        VM.NeedsPassphraseConfirmation = false;
        VM.State = BrokerLifecycle.Unlocking;
        VM.StatusText = withHello ? "Waiting for Windows Hello verification…"
            : passphrase is null ? "Waiting for the broker's secure masked prompt…" : "Unlocking…";
        try
        {
            _unlocking = CancellationTokenSource.CreateLinkedTokenSource(_lifetime.Token);
            uint next = unchecked(broker.Generation + 1);
            uint generation = passphrase is not null
                ? await broker.UnlockWithPassphraseAsync(passphrase, confirm, _unlocking.Token)
                : await broker.UnlockAsync(withHello ? UnlockMode.HelloPrf : UnlockMode.BrokerPrompt, _unlocking.Token);
            if (!IsCurrentAccess(epoch) || !IsCurrentBroker(broker)) return;
            if (generation != next || broker.Generation != next)
                throw new BrokerProtocolException("Unexpected unlock generation.");

            // Do not arm Enter with the first password when Hello returns.
            _awaitingSelection = _shortcutPending;
            if (!await RefreshLifecycleAsync(broker, epoch, BrokerLifecycle.Unlocked)
                || !IsCurrentAccess(epoch) || !IsCurrentBroker(broker)) return;
            _shortcutPending = false;
            ResetPassphraseUi();
            VM.StatusText = "Unlocked.";
            await RefreshAsync();
        }
        catch (BrokerRequestException ex) when (passphrase is not null && ex.Status == BrokerStatus.ConfirmationRequired)
        {
            if (await RefreshLifecycleAsync(broker, epoch, BrokerLifecycle.Locked) && IsCurrentAccess(epoch))
            {
                VM.NeedsPassphraseConfirmation = true;
                VM.StatusText = "Type the passphrase again to confirm.";
            }
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or BrokerProtocolException)
        {
            // Cancelled lifecycle I/O closes the channel. Never try to recover
            // an uncertain success with a status refresh.
            await DiscardSessionAsync(broker, ex);
        }
        catch (Exception ex) when (ex is BrokerRequestException or ArgumentException)
        {
            if (!IsCurrentAccess(epoch) || !IsCurrentBroker(broker)) return;
            ReportBrokerFailure(withHello ? "Windows Hello unlock" : "Unlock", ex);
            await RefreshLifecycleAsync(broker, epoch, BrokerLifecycle.Locked);
        }
        finally
        {
            _unlocking?.Dispose();
            _unlocking = null;
        }
    }

    private void ReportBrokerFailure(string action, Exception ex, bool inSettings = false)
    {
        bool cancelled = ex is BrokerRequestException { Status: BrokerStatus.Cancelled };
        bool timeout = ex is OperationCanceledException or BrokerRequestException { Status: BrokerStatus.Timeout };
        string title = $"{action} {(cancelled ? "cancelled" : timeout ? "timed out" : "failed")}";
        string message = timeout ? "The broker did not respond in time. Check the status before trying again." : ex.Message;
        VM.StatusText = title + ".";
        if (inSettings) VM.HelloResultText = cancelled ? VM.StatusText : message;
        VM.ShowBrokerError(title, message, warning: cancelled);
    }

    /// <summary>
    /// Lock-screen passphrase unlock (wire mode 2). The passphrase is read from
    /// <see cref="PassphraseBox"/> and UTF-8 encoded here (accepted weakening:
    /// it exists in this process and crosses the pipe); the byte buffers are
    /// zeroized on every outcome. A <see cref="BrokerStatus.ConfirmationRequired"/>
    /// answer keeps the passphrase box and reveals the confirmation box; every
    /// other outcome clears both boxes.
    /// </summary>
    private async Task UnlockWithPassphraseAsync(bool withConfirmation)
    {
        if (_shortcutPending || !VM.IsLocked || Interlocked.Exchange(ref _passphraseUnlockRunning, 1) != 0)
        {
            return;
        }

        long epoch = _accessEpoch;
        byte[]? passphrase = null;
        byte[]? confirm = null;
        bool keepPassphraseBox = false;
        try
        {
            try
            {
                passphrase = NameCodec.Utf8Bytes(PassphraseBox.Password);
                confirm = withConfirmation ? NameCodec.Utf8Bytes(ConfirmPassphraseBox.Password) : null;
            }
            catch (ArgumentException ex)
            {
                VM.ShowError("Unlock failed", ex.Message, warning: true);
                return;
            }

            if (passphrase.Length == 0)
            {
                return;
            }

            try
            {
                await _brokerGate.WaitAsync(_lifetime.Token);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            try
            {
                await UnlockCoreAsync(epoch, withHello: false, passphrase, confirm);
                keepPassphraseBox = VM.NeedsPassphraseConfirmation;
            }
            finally
            {
                _brokerGate.Release();
            }
        }
        finally
        {
            if (passphrase is not null)
            {
                Array.Clear(passphrase);
            }
            if (confirm is not null)
            {
                Array.Clear(confirm);
            }
            if (!keepPassphraseBox)
            {
                PassphraseBox.Password = string.Empty;
            }
            ConfirmPassphraseBox.Password = string.Empty;
            Interlocked.Exchange(ref _passphraseUnlockRunning, 0);
        }
    }

    /// <summary>Resets the lock-screen passphrase UI (explicit lock, channel loss).</summary>
    private void ResetPassphraseUi()
    {
        VM.NeedsPassphraseConfirmation = false;
        PassphraseBox.Password = string.Empty;
        ConfirmPassphraseBox.Password = string.Empty;
    }

    public Task LockAsync() => RevokeSessionAsync(forShortcut: false, clearClipboard: VM.ClearClipboardOnLock);

    private async Task RevokeSessionAsync(bool forShortcut, bool clearClipboard)
    {
        // WM_HOTKEY runs on the UI thread. Revoke synchronously, before
        // foregrounding the window or yielding to queued input (notably Enter).
        long epoch = ++_accessEpoch;
        _shortcutPending = forShortcut;
        bool interruptedEnrollment = _enrollment is not null;
        bool needsLock = !VM.IsLocked;
        if (needsLock || forShortcut)
        {
            ApplyLifecycle(BrokerLifecycle.Locking, VM.Hello, null);
            VM.StatusText = "Locking…";
        }
        ResetPassphraseUi();
        SettingsButton.Flyout?.Hide();
        _enrollment?.Cancel();
        _ = _unlocking?.CancelAsync();
        if (forShortcut)
        {
            VM.ClearError();
            ShowFromAnywhere();
        }
        else if (!needsLock) return;

        await _brokerGate.WaitAsync();
        try
        {
            if (!IsCurrentAccess(epoch)) return;
            BrokerClient? broker = forShortcut ? await EnsureBrokerCoreAsync() : _broker;
            if (!IsCurrentAccess(epoch) || broker is null || !IsCurrentBroker(broker)) return;
            try
            {
                // Lock is idempotent, including on an already locked broker.
                // Its acknowledgement must precede any new PRF assertion.
                uint next = unchecked(broker.Generation + 1);
                uint generation = await broker.LockAsync(clearClipboard, _lifetime.Token);
                if (!IsCurrentAccess(epoch) || !IsCurrentBroker(broker)) return;
                if (generation != next || broker.Generation != next)
                    throw new BrokerProtocolException("Unexpected lock generation.");
            }
            catch (Exception ex) when (ex is IOException or BrokerRequestException or OperationCanceledException or BrokerProtocolException)
            {
                await DiscardSessionAsync(broker, ex);
                return;
            }

            // An enrollment cancellation may have raced the binding replace.
            if (forShortcut || interruptedEnrollment)
            {
                if (!await RefreshLifecycleAsync(broker, epoch, BrokerLifecycle.Locked)
                    || !IsCurrentAccess(epoch) || !IsCurrentBroker(broker)) return;
            }
            else
            {
                ApplyLifecycle(BrokerLifecycle.Locked, VM.Hello, null);
            }
            VM.StatusText = "Locked.";
            if (forShortcut) await UnlockCoreAsync(epoch, withHello: true);
        }
        finally
        {
            _brokerGate.Release();
            if (IsCurrentAccess(epoch) && _shortcutPending)
            {
                _shortcutPending = false;
                ApplyStateChrome();
            }
        }
    }

    public Task RefreshAsync()
    {
        _nameIndex = null;
        return RefreshResultsAsync();
    }

    private async Task RefreshResultsAsync()
    {
        BrokerClient? broker = _broker;
        if (broker is null || !VM.IsUnlocked)
        {
            return;
        }

        long listEpoch = Interlocked.Increment(ref _listEpoch);
        CancellationToken token = _lifetime.Token;
        try
        {
            byte[]? needle = EncodeNeedle(VM.SearchText);
            if (needle is null)
            {
                // No name can contain a needle longer than 255 bytes.
                VM.Results.Clear();
                _resultsQuery = VM.SearchText;
                ResetLogoViewport();
                VM.SetGroups(Array.Empty<SecretGroup>());
                SelectGroup(null, null, 0);
                VM.Codes.Clear();
                VM.StatusText = "No entries match.";
                return;
            }

            uint total;
            List<EntryItem> entries;
            if (_nameIndex is { } index)
            {
                entries = needle.Length == 0 ? index : index.FindAll(item => ContainsName(item.RawName, needle));
                total = (uint)entries.Count;
            }
            else
            {
                var page = await broker.ListAllAsync(needle, token);
                if (listEpoch != Interlocked.Read(ref _listEpoch) || !VM.IsUnlocked) return;
                CancelLogoLoads();
                total = page.Total;
                entries = page.Entries.ConvertAll(static info => new EntryItem(info));
                // On a truncated page, the next query still searches the whole store.
                if (needle.Length == 0 && entries.Count == total) _nameIndex = entries;
            }

            // Selection is preserved by GroupKey with field (FieldPath, Slot):
            // rows are (raw name, slot) identity and raw names may repeat.
            bool keepSelection = _resultsQuery == VM.SearchText;
            string? previousKey = keepSelection ? VM.SelectedGroup?.GroupKey : null;
            string? previousFieldPath = keepSelection ? VM.SelectedField?.FieldPath : null;
            ulong previousSlot = keepSelection && VM.SelectedField is { } previousField ? previousField.Slot : 0;
            _resultsQuery = null;
            VM.Results.Clear();
            foreach (EntryItem item in entries)
            {
                VM.Results.Add(item);
            }

            _resultsQuery = VM.SearchText;
            List<SecretGroup> groups = GroupBuilder.Build(entries);
            ResetLogoViewport();
            _syncingGroupSelection = true;
            VM.SetGroups(groups);
            _syncingGroupSelection = false;
            SecretGroup? restore = previousKey is null ? null : groups.Find(g => g.GroupKey == previousKey);
            SelectGroup(restore ?? (_awaitingSelection ? null : groups.FirstOrDefault()),
                restore is null ? null : previousFieldPath, previousSlot);
            // A search result count is stale by the time the user opens Details.
            VM.StatusText = _showingTools ? $"Refreshed {VM.EntryCountText}." : string.Empty;
            if (_showingTools && VM.ActiveView == ShellView.Codes)
                await RefreshCodesAsync(broker, listEpoch, token);
        }
        catch (OperationCanceledException)
        {
        }
        catch (BrokerRequestException ex)
        {
            if (listEpoch == Interlocked.Read(ref _listEpoch))
            {
                VM.ShowBrokerError("Refresh failed", ex.Message, warning: true);
            }
        }
        catch (IOException ex)
        {
            await HandleChannelLostAsync(ex, broker);
        }
    }

    private static bool ContainsName(ReadOnlySpan<byte> name, ReadOnlySpan<byte> needle)
    {
        // Match broker List: ASCII case folding over raw bytes, including '/'.
        static byte Fold(byte b) => b is >= (byte)'A' and <= (byte)'Z' ? (byte)(b + 32) : b;
        for (int i = 0; i <= name.Length - needle.Length; i++)
        {
            int j = 0;
            while (j < needle.Length && Fold(name[i + j]) == Fold(needle[j])) j++;
            if (j == needle.Length) return true;
        }
        return false;
    }

    private async Task RefreshCodesAsync(BrokerClient broker, long listEpoch, CancellationToken token)
    {
        var codeEntries = VM.Results.Where(row => NameCodec.IsAutoIndexedCodeName(row.RawName))
            .Take(MaxCodeEntries).Select(row => row.Info).ToArray();
        var items = new List<CodeItem>(codeEntries.Length);
        foreach (EntryInfo info in codeEntries)
        {
            try
            {
                EntryDetail detail = await broker.MetaAsync(info.RawName, token);
                if (detail.IsCode)
                {
                    items.Add(new CodeItem(info, detail.CodeRemainingSeconds));
                }
            }
            catch (Exception)
            {
                // One unreadable entry must not break the Codes view.
            }
        }

        if (listEpoch != Interlocked.Read(ref _listEpoch) || !VM.IsUnlocked || !_showingTools || VM.ActiveView != ShellView.Codes)
        {
            return;
        }

        VM.Codes.Clear();
        foreach (CodeItem item in items)
        {
            VM.Codes.Add(item);
        }
    }

    public Task CopySelectedAsync() => CopyCoreAsync(ResolveCopyTarget(), CopyMode.Auto);

    /// <summary>
    /// Code copy for the selected group: its code field (contract: CopyCodeAsync
    /// uses <see cref="SecretGroup.CodeEntry"/>), otherwise feedback — never a
    /// guessed target.
    /// </summary>
    public Task CopyCodeAsync(EntryItem? entry)
    {
        EntryItem? code = entry ?? VM.SelectedGroup?.CodeEntry;
        if (code is null)
        {
            ShowFeedback("No authenticator code is linked to this item.");
            return Task.CompletedTask;
        }

        return CopyCoreAsync(code, CopyMode.Code);
    }

    private async Task CopySelectedCodeAsync()
    {
        if (ResolveEditTarget() is not { } selected || _broker is not { } broker || !HasCurrentSelection) return;
        long epoch = _selectionEpoch;
        try
        {
            List<EntryInfo> targets = await broker.CodeTargetsAsync(selected.Info, _lifetime.Token);
            if (!HasCurrentSelection || epoch != _selectionEpoch || !ReferenceEquals(broker, _broker)) return;
            if (targets.Count == 0)
            {
                CodeAction.IsEnabled = CopyCodeButton.IsEnabled = false;
                ShowFeedback("No authenticator code is linked to this item.");
                return;
            }
            if (targets.Count == 1)
            {
                await CopyCoreAsync(new EntryItem(targets[0]), CopyMode.Code);
                return;
            }

            // Never guess between two accounts or pick the first matching label.
            _codeChooser?.Hide();
            var chooser = new MenuFlyout();
            foreach (EntryInfo target in targets)
            {
                var item = new MenuFlyoutItem { Text = target.DisplayName };
                item.Click += async (_, _) =>
                {
                    if (HasCurrentSelection && epoch == _selectionEpoch && ReferenceEquals(broker, _broker))
                        await CopyCoreAsync(new EntryItem(target), CopyMode.Code);
                };
                chooser.Items.Add(item);
            }
            _codeChooser = chooser;
            chooser.Closed += (_, _) => { if (_codeChooser == chooser) _codeChooser = null; };
            chooser.ShowAt(_showingTools ? CopyCodeButton : CodeAction);
        }
        catch (BrokerRequestException ex) { VM.ShowBrokerError("Code unavailable", ex.Message, warning: true); }
        catch (IOException ex) { await HandleChannelLostAsync(ex, broker); }
        catch (OperationCanceledException) { }
    }

    private async Task CopyCoreAsync(EntryItem? entry, CopyMode mode)
    {
        BrokerClient? broker = _broker;
        if (broker is null || entry is null || !VM.IsUnlocked)
        {
            return;
        }

        long epoch = _selectionEpoch;
        bool dismiss = !_showingTools;
        try
        {
            CopyOutcome outcome = mode == CopyMode.Code
                ? await broker.CodeAsync(entry.Info, _lifetime.Token)
                : await broker.CopyAsync(entry.Info, mode, _lifetime.Token);
            if (VM.IsUnlocked && ReferenceEquals(broker, _broker) && epoch == _selectionEpoch)
            {
                ShowFeedback($"Copied. Clipboard clears in {Math.Max(1, (int)(outcome.ClipboardTtlMs / 1000))} s.");
                if (dismiss)
                {
                    await Task.Delay(350);
                    if (VM.IsUnlocked && !_showingTools && epoch == _selectionEpoch) HideToTray(afterCopy: true);
                }
            }
        }
        catch (BrokerRequestException ex)
        {
            VM.ShowBrokerError("Copy failed", ex.Message, warning: true);
        }
        catch (IOException ex)
        {
            await HandleChannelLostAsync(ex, broker);
        }
        catch (OperationCanceledException) { }
    }

    public void OnSelectionChanged(EntryItem? entry)
    {
        Interlocked.Increment(ref _selectionEpoch);
        _codeChooser?.Hide();
        PaletteFeedback.Visibility = Visibility.Collapsed;
        UpdateResultActions();
        if (_showingTools && VM.ActiveView == ShellView.Details) _ = LoadDetailsAsync(entry);
    }

    // ---- grouped selection (GroupsList / GroupFieldsList) ----------------

    /// <summary>
    /// Selects a group and its field. Field restoration is by exact
    /// (FieldPath, Slot) — rows are (raw name, slot) identity and raw names may
    /// repeat — falling back to the first row in sort order, then the password
    /// field, then the first field.
    /// </summary>
    private void SelectGroup(SecretGroup? group, string? fieldPath, ulong fieldSlot)
    {
        EntryItem? field = null;
        _syncingGroupSelection = true;
        try
        {
            if (!ReferenceEquals(GroupsList.SelectedItem, group))
            {
                GroupsList.SelectedItem = group;
            }

            VM.SelectedGroup = group;
            if (group is not null)
            {
                _awaitingSelection = false;
                if (fieldPath is not null)
                {
                    List<EntryItem> matches = group.Entries.Where(item => item.FieldPath == fieldPath).ToList();
                    field = matches.Find(item => item.Slot == fieldSlot) ?? (matches.Count > 0 ? matches[0] : null);
                }

                field ??= group.PasswordEntry ?? group.Entries.FirstOrDefault();
            }

            VM.SelectedField = field;
            VM.SelectedEntry = field;
            if (!ReferenceEquals(GroupFieldsList.SelectedItem, field))
            {
                GroupFieldsList.SelectedItem = field;
            }
        }
        finally
        {
            _syncingGroupSelection = false;
        }

        OnSelectionChanged(field);
    }

    private void GroupsList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_syncingGroupSelection)
        {
            return;
        }

        SelectGroup(GroupsList.SelectedItem as SecretGroup, null, 0);
    }

    private void GroupFieldsList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_syncingGroupSelection)
        {
            return;
        }

        EntryItem? field = GroupFieldsList.SelectedItem as EntryItem;
        VM.SelectedField = field;
        VM.SelectedEntry = field;
        OnSelectionChanged(field);
    }

    /// <summary>Opens the selected group's field list (footer Open action).</summary>
    private void OpenGroup_Click(object sender, RoutedEventArgs e)
    {
        SecretGroup? group = (sender as FrameworkElement)?.Tag as SecretGroup ?? VM.SelectedGroup;
        if (group is null)
        {
            return;
        }

        if (!ReferenceEquals(VM.SelectedGroup, group))
        {
            SelectGroup(group, null, 0);
        }

        SelectView(ShellView.Details);
    }

    /// <summary>
    /// Opens the field's stored link in the default browser. The URL value is
    /// fetched through the broker (accepted weakening) and is never logged or
    /// echoed in error UI.
    /// </summary>
    private async void OpenUrl_Click(object sender, RoutedEventArgs e)
    {
        EntryItem? field = (sender as FrameworkElement)?.Tag as EntryItem ?? VM.SelectedGroup?.UrlEntry;
        if (field is null || _broker is not { } broker || !VM.IsUnlocked)
        {
            return;
        }

        try
        {
            byte[] rawUrl = await broker.GetUrlAsync(field.RawName, _lifetime.Token);
            string url = NameCodec.ToDisplayString(rawUrl);
            if (Uri.TryCreate(url, UriKind.Absolute, out Uri? uri)
                && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp))
            {
                await Launcher.LaunchUriAsync(uri);
                return;
            }

            VM.ShowBrokerError("Open link", "The stored link is not a valid web address.", warning: true);
        }
        catch (OperationCanceledException)
        {
        }
        catch (IOException ex)
        {
            await HandleChannelLostAsync(ex, broker);
        }
        catch (Exception)
        {
            VM.ShowBrokerError("Open link", "The stored link could not be opened.", warning: true);
        }
    }

    private void CopyField_Click(object sender, RoutedEventArgs e)
    {
        EntryItem? field = (sender as FrameworkElement)?.Tag as EntryItem;
        _ = CopyCoreAsync(field ?? ResolveCopyTarget(), CopyMode.Auto);
    }

    private void CopyFieldCode_Click(object sender, RoutedEventArgs e)
    {
        EntryItem? field = (sender as FrameworkElement)?.Tag as EntryItem;
        _ = CopyCodeAsync(field);
    }

    // ---- lock-screen passphrase -----------------------------------------

    private void PassphraseBox_KeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key != VirtualKey.Enter)
        {
            return;
        }

        e.Handled = true;
        _ = UnlockWithPassphraseAsync(withConfirmation: false);
    }

    private void ConfirmPassphraseBox_KeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key != VirtualKey.Enter)
        {
            return;
        }

        e.Handled = true;
        _ = UnlockWithPassphraseAsync(withConfirmation: true);
    }

    private void FocusPassphrase()
    {
        if (VM.NeedsPassphraseConfirmation)
        {
            ConfirmPassphraseBox.Focus(FocusState.Programmatic);
        }
        else
        {
            PassphraseBox.Focus(FocusState.Programmatic);
        }
    }

    // ---- group logo (accepted weakening: one stored url value enters the UI)

    // WinUI realizes offscreen containers too. Only request URLs for rows
    // actually in view, after scrolling or typing settles.
    private void GroupsList_LayoutUpdated(object? sender, object e) => UpdateLogoViewport();

    private void UpdateLogoViewport()
    {
        if (!VM.FetchFavicons || !VM.IsUnlocked || _showingTools || VM.Groups.Count == 0
            || !AppWindow.IsVisible || GroupsList.ItemsPanelRoot is not ItemsStackPanel panel)
            return;

        int first = panel.FirstVisibleIndex;
        int last = Math.Min(panel.LastVisibleIndex, VM.Groups.Count - 1);
        if (first < 0 || last < first || _logoRange == (first, last)) return;
        _logoRange = (first, last);
        _logoDebounce.Stop();
        _logoDebounce.Start();
    }

    private void LoadVisibleLogos(object? sender, object e)
    {
        _logoDebounce.Stop();
        if (!VM.FetchFavicons || !VM.IsUnlocked || _showingTools || !AppWindow.IsVisible
            || _resultsQuery != VM.SearchText || _broker is not { } broker) return;

        int last = Math.Min(_logoRange.Last, VM.Groups.Count - 1);
        if (_logoRange.First < 0 || _logoRange.First > last) return;
        _logos ??= new GroupLogoService(broker, _nameIndex, _lifetime.Token);
        _logos.PopulateVisible(VM.Groups, _logoRange.First, last);
    }

    private void ResetLogoViewport()
    {
        _logoDebounce.Stop();
        _logoRange = (-1, -1);
    }

    private void CancelLogoLoads()
    {
        ResetLogoViewport();
        _logos?.Dispose();
        _logos = null;
    }

    private async Task LoadDetailsAsync(EntryItem? entry)
    {
        long selectionEpoch = Interlocked.Increment(ref _selectionEpoch);
        if (entry is null)
        {
            VM.SelectedDisplayName = string.Empty;
            VM.SelectedMetaText = "Select an entry to see its details.";
            return;
        }

        VM.SelectedDisplayName = entry.DisplayName;
        VM.SelectedMetaText = "Loading metadata…";
        BrokerClient? broker = _broker;
        if (broker is null)
        {
            return;
        }

        try
        {
            EntryDetail detail = await broker.MetaAsync(entry.RawName, _lifetime.Token);
            if (selectionEpoch != Interlocked.Read(ref _selectionEpoch) || !VM.IsUnlocked)
            {
                return; // stale response: selection or lifecycle changed
            }

            VM.SelectedMetaText = detail.Slot == entry.Slot
                ? BuildMetaText(entry, detail) : "This record changed or its name is ambiguous. Refresh before acting.";
        }
        catch (BrokerRequestException ex)
        {
            if (selectionEpoch == Interlocked.Read(ref _selectionEpoch))
            {
                VM.SelectedMetaText = ex.Message;
            }
        }
        catch (IOException ex)
        {
            await HandleChannelLostAsync(ex, broker);
        }
    }

    private static string BuildMetaText(EntryItem entry, EntryDetail detail)
    {
        string kind = detail.IsCode ? "Code (TOTP)" : "Secret";
        string text = $"{kind} · slot {detail.Slot} · value {detail.ValueLength} bytes · name {entry.RawName.Length} bytes (raw identity)";
        if (detail.IsCode)
        {
            text += $" · next code in {detail.CodeRemainingSeconds} s";
        }

        return text;
    }

    public Task EditSelectedAsync()
    {
        EntryItem? entry = ResolveEditTarget();
        if (entry is null)
        {
            return Task.CompletedTask;
        }

        SelectView(ShellView.Editor);
        VM.EditorAction = WriteAction.ReplaceTypedValue;
        EditorActionBox.SelectedIndex = (int)WriteAction.ReplaceTypedValue;
        VM.EditorNameText = entry.DisplayName;
        EditorNameBox.Text = entry.DisplayName;
        VM.EditorResultText = "Edit: the new value is entered in the broker's masked prompt.";
        return Task.CompletedTask;
    }

    public async Task RenewSelectedAsync()
    {
        EntryItem? entry = ResolveEditTarget();
        BrokerClient? broker = _broker;
        if (entry is null || broker is null)
        {
            return;
        }

        await RunWriteAsync(() => broker.UpdateAsync(entry.Slot, entry.RawName, null, UpdateMode.Renew, _lifetime.Token), "Renew");
    }

    public async Task TombstoneSelectedAsync()
    {
        EntryItem? entry = ResolveEditTarget();
        BrokerClient? broker = _broker;
        if (entry is null || broker is null)
        {
            return;
        }

        byte[] tombstoneName = TombstoneName(entry.RawName);
        await RunWriteAsync(() => broker.UpdateAsync(entry.Slot, entry.RawName, tombstoneName, UpdateMode.RenameOnly, _lifetime.Token), "Tombstone");
    }

    private static byte[] TombstoneName(byte[] rawName)
    {
        byte[] prefix = "DELETED:"u8.ToArray();
        byte[] result = new byte[prefix.Length + rawName.Length];
        prefix.CopyTo(result, 0);
        rawName.CopyTo(result, prefix.Length);
        return result;
    }

    public async Task ApplyEditorAsync()
    {
        BrokerClient? broker = _broker;
        if (broker is null || !VM.IsUnlocked)
        {
            return;
        }

        byte[] name;
        try
        {
            name = ResolveEditorName();
        }
        catch (ArgumentException ex)
        {
            VM.ShowError("Invalid name", ex.Message, warning: true);
            return;
        }

        try
        {
            Task<WriteOutcome> write = VM.EditorAction switch
            {
                WriteAction.NewRandom => broker.NewAsync(name, deterministic: false, Array.Empty<byte[]>(), _lifetime.Token),
                WriteAction.NewDeterministic => broker.NewAsync(name, deterministic: true, ParseSubkeys(VM.EditorSubkeysText), _lifetime.Token),
                WriteAction.SetTypedValue => broker.SetAsync(name, _lifetime.Token),
                WriteAction.ReplaceTypedValue => broker.UpdateAsync(ExpectSlotFor(name), name, null, UpdateMode.PromptValue, _lifetime.Token),
                WriteAction.RenameOnly => broker.UpdateAsync(ExpectSlotFor(name), name, ParseNewName(), UpdateMode.RenameOnly, _lifetime.Token),
                WriteAction.Renew => broker.UpdateAsync(ExpectSlotFor(name), name, null, UpdateMode.Renew, _lifetime.Token),
                WriteAction.Tombstone => broker.UpdateAsync(ExpectSlotFor(name), name, TombstoneName(name), UpdateMode.RenameOnly, _lifetime.Token),
                _ => throw new InvalidOperationException("Unknown editor action."),
            };

            await RunWriteAsync(() => write, "Write");
        }
        catch (ArgumentException ex)
        {
            VM.ShowError("Invalid input", ex.Message, warning: true);
        }
    }

    /// <summary>
    /// Resolves the editor name to exact raw bytes. When the editor text still
    /// matches the selected entry's display, the entry's original raw bytes are
    /// used so non-UTF-8 names keep their byte identity.
    /// </summary>
    private byte[] ResolveEditorName()
    {
        EntryItem? selected = ResolveEditTarget();
        if (selected is not null && selected.DisplayName == VM.EditorNameText)
        {
            return selected.RawName;
        }

        return NameCodec.FromDisplayString(VM.EditorNameText);
    }

    private byte[] ParseNewName()
    {
        if (string.IsNullOrEmpty(VM.EditorNewNameText))
        {
            throw new ArgumentException("A new name is required for a rename.");
        }

        return NameCodec.FromDisplayString(VM.EditorNewNameText);
    }

    /// <summary>
    /// Parses deterministic components, one per line. Components may legally
    /// contain commas and may NOT contain any byte ≤ 0x20 (upstream s_keylen
    /// rule), so line breaks are the only separator; blank lines are ignored.
    /// </summary>
    private static List<byte[]> ParseSubkeys(string text)
    {
        var subkeys = new List<byte[]>();
        foreach (string line in text.Split('\n'))
        {
            string component = line.Trim('\r', ' ', '\t');
            if (component.Length == 0)
            {
                continue;
            }

            byte[] bytes = NameCodec.Utf8Bytes(component);
            if (bytes.Length > NameCodec.MaxNameBytes)
            {
                throw new ArgumentException("A component exceeds 255 UTF-8 bytes.");
            }

            foreach (byte b in bytes)
            {
                if (b <= 0x20)
                {
                    throw new ArgumentException("Components must not contain whitespace or control bytes.");
                }
            }

            subkeys.Add(bytes);
        }

        return subkeys;
    }

    /// <summary>Compare-and-swap guard: only when the editor targets the selection.</summary>
    private ulong ExpectSlotFor(byte[] name)
    {
        EntryItem? selected = ResolveEditTarget();
        return selected is not null && selected.RawName.AsSpan().SequenceEqual(name) ? selected.Slot : 0;
    }

    private async Task RunWriteAsync(Func<Task<WriteOutcome>> write, string operation)
    {
        BrokerClient? broker = _broker;
        if (broker is null)
        {
            return;
        }

        try
        {
            WriteOutcome outcome = await write();
            VM.EditorResultText = DescribeWriteOutcome(outcome);
            VM.StatusText = operation + ": " + VM.EditorResultText;
            Interlocked.Increment(ref _listEpoch);
            await RefreshAsync();
        }
        catch (BrokerRequestException ex)
        {
            if (ex.Status is BrokerStatus.Conflict)
            {
                VM.ShowBrokerError(operation + " conflict", ex.Message + " Refresh and try again.");
                Interlocked.Increment(ref _listEpoch);
                await RefreshAsync();
            }
            else if (ex.Status is BrokerStatus.CommitUncertain)
            {
                VM.ShowBrokerError(operation + " uncertain", ex.Message + " Refresh before retrying.");
                Interlocked.Increment(ref _listEpoch);
                await RefreshAsync();
            }
            else if (ex.Status is BrokerStatus.ClipboardError && ex.Aux == (ushort)CommitState.Committed)
            {
                VM.EditorResultText = "Saved; secure clipboard copy failed.";
                VM.StatusText = operation + ": " + VM.EditorResultText;
                VM.ShowBrokerError(operation + " saved; copy failed", ex.Message, warning: true);
                Interlocked.Increment(ref _listEpoch);
                await RefreshAsync();
            }
            else
            {
                VM.ShowBrokerError(operation + " failed", ex.Message, warning: true);
            }
        }
        catch (IOException ex)
        {
            await HandleChannelLostAsync(ex, broker);
        }
    }

    private static string DescribeWriteOutcome(WriteOutcome outcome)
    {
        string message = outcome.Commit switch
        {
            CommitState.Committed => "Saved.",
            CommitState.NotCommitted => "Nothing was written (store unchanged).",
            CommitState.Unknown => "Commit outcome uncertain — refresh before retrying.",
            _ => "Done.",
        };

        if (outcome.Commit == CommitState.Committed && outcome.WarnBits != 0)
        {
            if ((outcome.WarnBits & 0x4) != 0)
            {
                message += " Saved (recovered from a crashed writer; no store-integrity claim).";
            }

            if ((outcome.WarnBits & 0x3) != 0)
            {
                message += " Saved (status reporting failed).";
            }
        }

        if (outcome.ClipboardTtlMs > 0)
        {
            message += $" The generated value is on the broker's secure clipboard (clears in {Math.Max(1, (int)(outcome.ClipboardTtlMs / 1000))} s).";
        }

        return message;
    }

    private enum HelloAction { Enroll, Forget, Refresh }

    public Task EnrollHelloAsync() => RunHelloActionAsync(HelloAction.Enroll);
    public Task ForgetHelloAsync() => RunHelloActionAsync(HelloAction.Forget);
    public Task RefreshStatusAsync() => RunHelloActionAsync(HelloAction.Refresh);

    private async Task RunHelloActionAsync(HelloAction action)
    {
        if (_shortcutPending || VM.IsBusy) return;
        long epoch = _accessEpoch;
        await _brokerGate.WaitAsync(_lifetime.Token);
        try
        {
            if (!IsCurrentAccess(epoch) || _broker is not { } broker || !VM.BrokerConnected) return;
            if (action == HelloAction.Enroll && (!VM.IsUnlocked || !VM.HelloAvailable)) return;
            if (action == HelloAction.Forget && VM.Hello is not (HelloState.Enrolled or HelloState.BindingError)) return;

            VM.ClearError();
            VM.HelloResultText = string.Empty;
            VM.HelloProgressText = action switch
            {
                HelloAction.Enroll => "Follow the Windows Hello prompts to create and verify your passkey…",
                HelloAction.Forget => "Removing the Windows Hello binding…",
                _ => "Checking Windows Hello…",
            };
            try
            {
                if (action == HelloAction.Refresh)
                {
                    HelloInfo info = await broker.HelloAsync(_lifetime.Token);
                    if (!IsCurrentAccess(epoch) || !IsCurrentBroker(broker)) return;
                    if (info.Lifecycle != VM.State || info.Generation != broker.Generation)
                    {
                        await DiscardSessionAsync(broker, new BrokerProtocolException("Unexpected broker state."));
                        return;
                    }
                    ApplyLifecycle(info.Lifecycle, info.Hello, info.Caps);
                    VM.StatusText = VM.HelloStateText;
                    return;
                }

                HelloStateResult result;
                if (action == HelloAction.Enroll)
                {
                    _enrollment = CancellationTokenSource.CreateLinkedTokenSource(_lifetime.Token);
                    result = await broker.HelloEnrollAsync(_enrollment.Token);
                }
                else
                {
                    result = await broker.HelloForgetAsync(_lifetime.Token);
                }
                if (!IsCurrentAccess(epoch) || !IsCurrentBroker(broker)) return;
                VM.Hello = result.Hello;
                VM.StatusText = VM.HelloStateText;
                if (VM.IsUnlocked) ShowFeedback(VM.HelloStateText);
            }
            catch (IOException ex)
            {
                await HandleChannelLostAsync(ex, broker);
            }
            catch (Exception ex) when (ex is BrokerRequestException or OperationCanceledException or BrokerProtocolException)
            {
                if (!IsCurrentAccess(epoch) || !IsCurrentBroker(broker)) return;
                ReportBrokerFailure("Windows Hello", ex, inSettings: true);
                if (action != HelloAction.Refresh)
                {
                    string detail = VM.HelloResultText;
                    if (await RefreshLifecycleAsync(broker, epoch, VM.State)) VM.HelloResultText = detail;
                }
            }
        }
        finally
        {
            _enrollment?.Dispose();
            _enrollment = null;
            VM.HelloProgressText = string.Empty;
            _brokerGate.Release();
        }
    }

    public Task RetryBrokerAsync() => StartBrokerAsync();

    public void OnSearchTextChanged(string text)
    {
        if (!VM.IsUnlocked) return;
        _awaitingSelection = false;
        _resultsQuery = null;
        SelectGroup(null, null, 0);
        UpdateResultActions();
        VM.SearchText = text;
        Interlocked.Increment(ref _listEpoch);
        _searchDebounce.Stop();
        if (_nameIndex is not null) _ = RefreshResultsAsync();
        else _searchDebounce.Start();
    }

    public void SetActiveView(ShellView view) => SelectView(view);

    private void SelectView(ShellView view)
    {
        if (!VM.IsUnlocked) return;
        SettingsButton.Flyout?.Hide();
        _codeChooser?.Hide();
        _showingTools = true;
        PaletteFeedback.Visibility = Visibility.Collapsed;
        _syncingView = true;
        VM.SetActiveView(view);
        ViewSelector.SelectedItem = view switch
        {
            ShellView.Codes => CodesTab,
            ShellView.Editor => EditorTab,
            _ => DetailsTab,
        };
        SetPanelVisibility(view);
        _syncingView = false;
        ApplyWorkspace();
        if (view == ShellView.Details) _ = LoadDetailsAsync(VM.SelectedEntry);
        if (view == ShellView.Codes && _broker is { } broker)
            _ = RefreshCodesAsync(broker, _listEpoch, _lifetime.Token);
        ViewSelector.Focus(FocusState.Programmatic);
    }

    private void SetPanelVisibility(ShellView view)
    {
        DetailsPanel.Visibility = ToVisibility(view == ShellView.Details);
        CodesPanel.Visibility = ToVisibility(view == ShellView.Codes);
        EditorPanel.Visibility = ToVisibility(view == ShellView.Editor);
    }

    // ---- timers ----------------------------------------------------------

    private void SearchDebounce_Tick(object? sender, object e)
    {
        _searchDebounce.Stop();
        _ = RefreshResultsAsync();
    }

    private void CodeTicker_Tick(object? sender, object e)
    {
        bool anyExpired = false;
        foreach (CodeItem item in VM.Codes)
        {
            item.Tick();
            if (item.SecondsLeft == 0)
            {
                anyExpired = true;
            }
        }

        if (anyExpired && !_codesRefreshRunning && VM.IsUnlocked)
        {
            _ = RefreshCodeCountdownsAsync();
        }
    }

    private async Task RefreshCodeCountdownsAsync()
    {
        BrokerClient? broker = _broker;
        if (broker is null)
        {
            return;
        }

        _codesRefreshRunning = true;
        try
        {
            foreach (CodeItem item in VM.Codes.ToArray())
            {
                try
                {
                    EntryDetail detail = await broker.MetaAsync(item.Info.RawName, _lifetime.Token);
                    if (!VM.IsUnlocked)
                    {
                        return;
                    }

                    item.RefreshRemaining(detail.CodeRemainingSeconds);
                }
                catch (Exception)
                {
                    // Countdown stays until the next refresh; nothing secret here.
                }
            }
        }
        finally
        {
            _codesRefreshRunning = false;
        }
    }

    // ---- VM chrome -------------------------------------------------------

    private void VM_PropertyChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        switch (e.PropertyName)
        {
            case nameof(ShellViewModel.State):
            case nameof(ShellViewModel.NeedsPassphraseConfirmation):
            case nameof(ShellViewModel.SelectedGroup):
                ApplyStateChrome();
                break;
            case nameof(ShellViewModel.ErrorIsWarning):
                ShellInfoBar.Severity = VM.ErrorIsWarning ? InfoBarSeverity.Warning : InfoBarSeverity.Error;
                break;
        }
    }

    private void ApplyStateChrome()
    {
        if (!VM.IsUnlocked)
        {
            _showingTools = false;
            _codeChooser?.Hide();
            PaletteFeedback.Visibility = Visibility.Collapsed;
        }
        SettingsButton.IsEnabled = VM.IsUnlocked || (VM.IsLocked && !_shortcutPending);
        PassphraseBox.IsEnabled = ConfirmPassphraseBox.IsEnabled = VM.IsLocked && !_shortcutPending;
        LockedHero.Visibility = ToVisibility(!VM.IsUnlocked);
        ConfirmPassphraseBox.Visibility = ToVisibility(VM.NeedsPassphraseConfirmation);
        GroupsList.Visibility = ToVisibility(VM.IsUnlocked && !_showingTools);
        GroupFieldsList.Visibility = ToVisibility(VM.IsUnlocked && VM.SelectedGroup is not null);
        ApplyWorkspace();
        if (VM.IsUnlocked) DispatcherQueue.TryEnqueue(ShowSearch);
        else if (VM.IsLocked && !_shortcutPending) DispatcherQueue.TryEnqueue(FocusPassphrase);
        Title = VM.WindowTitle;
        UpdateTrayTooltip();
    }

    private bool HasCurrentSelection => VM.IsUnlocked && _resultsQuery == SearchBox.Text && ResolveCopyTarget() is not null;

    /// <summary>Copy target: the selected field, else the group's password field, else its first field.</summary>
    private EntryItem? ResolveCopyTarget() =>
        VM.SelectedField ?? VM.SelectedGroup?.PasswordEntry ?? VM.SelectedGroup?.Entries.FirstOrDefault();

    /// <summary>Editor target: the selected field, else the group's password field.</summary>
    private EntryItem? ResolveEditTarget() =>
        VM.SelectedField ?? VM.SelectedGroup?.PasswordEntry;

    private static string CopyLabelFor(EntryItem? target) => target switch
    {
        null => "Copy password",
        { IsCode: true } => "Copy code",
        { IsUsername: true } => "Copy username",
        { IsUrl: true } => "Copy url",
        { IsPassword: true } => "Copy password",
        _ => "Copy secret",
    };

    private void ApplyWorkspace()
    {
        SearchPane.Visibility = ShortcutFooter.Visibility = ToVisibility(VM.IsUnlocked && !_showingTools);
        if (VM.IsUnlocked && !_showingTools) UpdateLogoViewport();
        else ResetLogoViewport();
        SecondaryPane.Visibility = ToVisibility(VM.IsUnlocked && _showingTools);
        if (VM.IsUnlocked && _showingTools && VM.ActiveView == ShellView.Codes)
            _codeTicker.Start();
        else
            _codeTicker.Stop();
        UpdateResultActions();
    }

    private void UpdateResultActions()
    {
        bool ready = HasCurrentSelection;
        PrimaryAction.IsEnabled = CodeAction.IsEnabled = OpenAction.IsEnabled = CopyCodeButton.IsEnabled = ready;
        PrimaryActionLabel.Text = CopyLabelFor(ResolveCopyTarget());
        EmptyResults.Visibility = ToVisibility(VM.IsUnlocked && _resultsQuery == SearchBox.Text && VM.Groups.Count == 0);
    }

    private void ShowFeedback(string message)
    {
        // The tools pane already has a live status line beside Back to search.
        VM.StatusText = message;
        if (_showingTools) return;
        PaletteFeedback.Text = message;
        PaletteFeedback.Visibility = Visibility.Visible;
    }

    private static Visibility ToVisibility(bool visible) => visible ? Visibility.Visible : Visibility.Collapsed;

    // ---- XAML events -----------------------------------------------------

    private void LockUnlock_Click(object sender, RoutedEventArgs e)
    {
        if (VM.IsUnlocked || VM.IsBusy)
        {
            _ = LockAsync();
        }
        else
        {
            FocusPassphrase();
        }
    }

    private void BackToSearch_Click(object sender, RoutedEventArgs e) => ShowSearch();
    private void ShowCodes_Click(object sender, RoutedEventArgs e) => SelectView(ShellView.Codes);
    private void ShowEditor_Click(object sender, RoutedEventArgs e) => SelectView(ShellView.Editor);

    private void PrimaryAction_Click(object sender, RoutedEventArgs e)
    {
        if (HasCurrentSelection) _ = CopySelectedAsync();
    }

    private void CodeAction_Click(object sender, RoutedEventArgs e) => _ = CopySelectedCodeAsync();

    private void Result_DoubleTapped(object sender, DoubleTappedRoutedEventArgs e)
    {
        DependencyObject? source = e.OriginalSource as DependencyObject;
        while (source is not null && source is not ListViewItem && source != GroupsList)
            source = VisualTreeHelper.GetParent(source);
        if (source is ListViewItem row && GroupsList.ItemFromContainer(row) is SecretGroup group)
        {
            SelectGroup(group, null, 0);
            SelectView(ShellView.Details);
            e.Handled = true;
        }
    }

    private void ShellInfoBar_Closed(InfoBar sender, InfoBarClosedEventArgs args) => VM.ClearError();

    private void SearchBox_TextChanging(TextBox sender, TextBoxTextChangingEventArgs args)
    {
        // TextChanged is queued: it can reset selection after a rapid Down/Enter.
        if (!_initializing && sender.Text != VM.SearchText) OnSearchTextChanged(sender.Text);
    }

    private void ViewSelector_SelectionChanged(SelectorBar sender, SelectorBarSelectionChangedEventArgs args)
    {
        if (_syncingView)
        {
            return;
        }

        ShellView view = sender.SelectedItem == CodesTab
            ? ShellView.Codes
            : sender.SelectedItem == EditorTab ? ShellView.Editor : ShellView.Details;
        SelectView(view);
    }

    private void EditorActionBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_initializing || EditorActionBox.SelectedIndex < 0)
        {
            return;
        }

        VM.EditorActionIndex = EditorActionBox.SelectedIndex;
    }

    private void EditorNameBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (!_initializing)
        {
            VM.EditorNameText = EditorNameBox.Text;
        }
    }

    private void EditorSubkeysBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (!_initializing)
        {
            VM.EditorSubkeysText = EditorSubkeysBox.Text;
        }
    }

    private void EditorNewNameBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (!_initializing)
        {
            VM.EditorNewNameText = EditorNewNameBox.Text;
        }
    }

    private void CopyCode_Click(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement element && element.DataContext is CodeItem item)
        {
            _ = CopyCodeAsync(new EntryItem(item.Info));
        }
    }

    private void ApplyHotkey_Click(object sender, RoutedEventArgs e) => RegisterHotkeyFromUi(save: true);

    private void LaunchAtSignIn_Toggled(object sender, RoutedEventArgs e)
    {
        if (!_initializing && sender is ToggleSwitch toggle)
        {
            _ = SetLaunchAtSignInAsync(toggle.IsOn);
        }
    }

    private void ClearClipboard_Toggled(object sender, RoutedEventArgs e)
    {
        if (!_initializing && sender is ToggleSwitch toggle)
        {
            VM.ClearClipboardOnLock = toggle.IsOn;
        }
    }

    private void Favicon_Toggled(object sender, RoutedEventArgs e)
    {
        if (_initializing || sender is not ToggleSwitch toggle)
        {
            return;
        }

        VM.FetchFavicons = toggle.IsOn;
        try
        {
            ApplicationData.Current.LocalSettings.Values[FaviconSettingsKey] = toggle.IsOn;
        }
        catch (Exception)
        {
            // The preference still applies for this session if persistence fails.
        }

        CancelLogoLoads();
        foreach (SecretGroup group in VM.Groups)
        {
            group.Logo = null;
        }

        if (toggle.IsOn) UpdateLogoViewport();
    }

    // ---- keyboard --------------------------------------------------------

    private static bool KeyDown(VirtualKey key) =>
        (InputKeyboardSource.GetKeyStateForCurrentThread(key) & CoreVirtualKeyStates.Down) != 0;

    private void Palette_PreviewKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Enter && (_shortcutPending || VM.IsBusy))
        {
            e.Handled = true;
            return;
        }
        if (!VM.IsUnlocked || e.Handled || KeyDown(VirtualKey.Menu) || KeyDown(VirtualKey.Shift) ||
            KeyDown(VirtualKey.LeftWindows) || KeyDown(VirtualKey.RightWindows)) return;
        bool ctrl = KeyDown(VirtualKey.Control);
        if (_showingTools)
        {
            // Let editors, drop-downs and multiline inputs keep their native key handling.
            if (e.Key == VirtualKey.Escape && !ctrl && !EditorActionBox.IsDropDownOpen)
            {
                ShowSearch();
                e.Handled = true;
            }
            return;
        }

        // Never steal Enter from a focused footer button or from settings.
        DependencyObject? origin = e.OriginalSource as DependencyObject;
        while (origin is not null && origin != SearchPane)
            origin = VisualTreeHelper.GetParent(origin);
        if (origin is null) return;
        switch (e.Key)
        {
            case VirtualKey.Up or VirtualKey.Down when !ctrl:
                if (_resultsQuery == SearchBox.Text && VM.Groups.Count > 0)
                {
                    GroupsList.SelectedIndex = Math.Clamp(GroupsList.SelectedIndex +
                        (e.Key == VirtualKey.Down ? 1 : -1), 0, VM.Groups.Count - 1);
                    GroupsList.ScrollIntoView(GroupsList.SelectedItem);
                }
                break;
            case VirtualKey.Enter:
                if (HasCurrentSelection && !e.KeyStatus.WasKeyDown && (!ctrl || CodeAction.IsEnabled))
                    _ = ctrl ? CopySelectedCodeAsync() : CopySelectedAsync();
                break;
            case VirtualKey.O when ctrl:
                if (HasCurrentSelection) SelectView(ShellView.Details);
                break;
            case VirtualKey.Escape when !ctrl:
                HideToTray();
                break;
            default:
                return;
        }
        e.Handled = true;
    }

    private void FocusSearch_Invoked(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        ShowSearch();
        args.Handled = true;
    }

    private void ToggleLock_Invoked(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        if (VM.IsUnlocked || VM.IsBusy)
        {
            _ = LockAsync();
        }
        else
        {
            FocusPassphrase();
        }

        args.Handled = true;
    }

    private void Unlock_Invoked(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        if (VM.IsLocked)
        {
            FocusPassphrase();
        }

        args.Handled = true;
    }

    private void Refresh_Invoked(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        _ = RefreshAsync();
        args.Handled = true;
    }

    private void ShowDetails_Invoked(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        SelectView(ShellView.Details);
        args.Handled = true;
    }

    private void ShowCodes_Invoked(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        SelectView(ShellView.Codes);
        args.Handled = true;
    }

    private void ShowEditor_Invoked(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        SelectView(ShellView.Editor);
        args.Handled = true;
    }

    // ---- hotkey / startup ------------------------------------------------

    private void OnHotkeyPressed(int hotkeyId)
    {
        if (_exiting || _shortcutPending || _hotkeys?.IsCurrent(hotkeyId) != true) return;
        _ = RevokeSessionAsync(forShortcut: true, clearClipboard: VM.ClearClipboardOnLock);
    }

    private static bool LoadFaviconSetting()
    {
        try
        {
            if (ApplicationData.Current.LocalSettings.Values[FaviconSettingsKey] is bool enabled)
            {
                return enabled;
            }
        }
        catch (Exception)
        {
            // Fall through to the default (enabled) preference.
        }

        return true;
    }

    private static HotkeyChoice LoadHotkeySetting()
    {
        try
        {
            if (ApplicationData.Current.LocalSettings.Values[HotkeySettingsKey] is string serialized &&
                HotkeyChoice.TryParse(serialized, out HotkeyChoice choice))
            {
                return choice;
            }
        }
        catch (Exception)
        {
            // Fall through to the default combination.
        }

        return new HotkeyChoice(Control: true, Alt: true, Shift: false, Win: false, VirtualKey: 'W');
    }

    private uint SelectedKeyValue()
    {
        int index = HotkeyKeyBox.SelectedIndex;
        return index >= 0 && index < HotkeyChoice.KnownKeys.Count
            ? HotkeyChoice.KnownKeys[index].Vk
            : (uint)'W';
    }

    private static int IndexOfKey(uint virtualKey)
    {
        for (int i = 0; i < HotkeyChoice.KnownKeys.Count; i++)
        {
            if (HotkeyChoice.KnownKeys[i].Vk == virtualKey)
            {
                return i;
            }
        }

        return -1;
    }

    private void UpdateTrayTooltip() =>
        _tray?.SetTooltip($"WSecret Quick Access — {VM.StateLabel} · {VM.HotkeyDisplayText}");

    private void RegisterHotkeyFromUi(bool save)
    {
        var choice = new HotkeyChoice(
            HotkeyCtrl.IsChecked == true,
            HotkeyAlt.IsChecked == true,
            HotkeyShift.IsChecked == true,
            HotkeyWin.IsChecked == true,
            SelectedKeyValue());

        if (_hotkeys is null) return;

        bool registered = _hotkeys.TryRegister(choice, out int win32Error);
        VM.HotkeyDisplayText = _hotkeys.Current?.DisplayText ?? "No shortcut";
        UpdateTrayTooltip();
        const string errorTitle = "Global shortcut";
        if (!registered)
        {
            string previous = _hotkeys.Current is null ? "" : $" {VM.HotkeyDisplayText} is still active.";
            VM.HotkeyErrorText = $"Windows couldn’t register {choice.DisplayText} (error {win32Error}). Choose another shortcut.{previous}";
            VM.ShowError(errorTitle, VM.HotkeyErrorText, warning: true);
            return;
        }

        if (VM.ErrorOpen && VM.ErrorTitle == errorTitle) VM.ClearError();
        VM.HotkeyErrorText = null;
        if (!save) return;
        try
        {
            ApplicationData.Current.LocalSettings.Values[HotkeySettingsKey] = choice.Serialize();
        }
        catch (Exception)
        {
            VM.HotkeyErrorText = $"{choice.DisplayText} is active for this session, but could not be saved.";
        }
    }

    private async Task LoadStartupStateAsync()
    {
        try
        {
            StartupTask task = await StartupTask.GetAsync(StartupTaskId);
            VM.LaunchAtSignIn = task.State == StartupTaskState.Enabled;
            LaunchAtSignInSwitch.IsOn = VM.LaunchAtSignIn;
        }
        catch (Exception ex)
        {
            VM.ShowError("Launch at sign-in", ex.Message, warning: true);
        }
    }

    private async Task SetLaunchAtSignInAsync(bool enable)
    {
        try
        {
            StartupTask task = await StartupTask.GetAsync(StartupTaskId);
            if (enable)
            {
                StartupTaskState state = await task.RequestEnableAsync();
                VM.LaunchAtSignIn = state == StartupTaskState.Enabled;
                if (!VM.LaunchAtSignIn)
                {
                    VM.ShowError("Launch at sign-in", "Windows did not enable launch at sign-in (state: " + state + ").", warning: true);
                }
            }
            else
            {
                task.Disable();
                VM.LaunchAtSignIn = false;
            }

            LaunchAtSignInSwitch.IsOn = VM.LaunchAtSignIn;
        }
        catch (Exception ex)
        {
            VM.LaunchAtSignIn = false;
            LaunchAtSignInSwitch.IsOn = false;
            VM.ShowError("Launch at sign-in", ex.Message, warning: true);
        }
    }

    // ---- misc ------------------------------------------------------------

    private static byte[]? EncodeNeedle(string searchText)
    {
        if (string.IsNullOrEmpty(searchText))
        {
            return Array.Empty<byte>();
        }

        // The needle is a case-insensitive substring match on raw name bytes
        // (upstream list semantics). Names are bounded to 255 bytes, so a
        // longer needle can never match; null means "impossible needle".
        byte[] bytes = NameCodec.Utf8Bytes(searchText);
        return bytes.Length <= NameCodec.MaxNameBytes ? bytes : null;
    }
}
