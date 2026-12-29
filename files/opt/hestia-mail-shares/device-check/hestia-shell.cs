// HestiaCP: a command shell on a Windows PC that belongs to the organization, for an administrator who
// has a session open in the security dashboard. hestia-shell.ps1 (a module of the Hestia agent) builds
// it on the PC from this source, in %ProgramFiles%\Hestia Shell, with the compiler that comes with
// Windows.
//
// It runs in two parts:
//   --run     as Windows' system account, from the moment the PC starts. It keeps one connection open
//             to the server and waits. When a session is opened it asks for a user name and password
//             of this PC and has Windows check them. Only then does it start Windows PowerShell, as
//             that person and with that person's rights (an administrator's, when they are one), and
//             passes what is typed in the dashboard to it and what it answers back. Without a right
//             password of this PC nothing is run: the server alone can run nothing here.
//   --notice  as the person who is signed in at the PC, for as long as a session lasts: a bar that says
//             who has a shell open, with a button that ends it.
// What is typed and answered is kept by the server, with the session. Nothing is kept here but a
// short log of when sessions began and ended (log.txt, no commands and no passwords).
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Net;
using System.Net.WebSockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Win32.SafeHandles;

[assembly: AssemblyTitle("Hestia command shell")]
[assembly: AssemblyProduct("Hestia command shell")]
[assembly: AssemblyDescription("A command shell for an administrator, after a sign-in of this PC")]
[assembly: AssemblyVersion("1.0.0.0")]

namespace Hestia {

static class Program {
	public const string Version = "1";
	public const int Tries = 6;		// sign-ins in one session: fewer than what locks an account
	public static readonly string Dir = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);

	[STAThread]
	static int Main(string[] args) {
		if (args.Length == 3 && args[0] == "--notice") return Notice.Run(args[1], args[2]);
		if (args.Length == 1 && args[0] == "--run") return Link.Run();
		return 2;
	}

	public static void Log(string text) {
		try {
			string file = Path.Combine(Dir, "log.txt");
			List<string> lines = new List<string>(File.Exists(file) ? File.ReadAllLines(file) : new string[0]);
			if (lines.Count > 300) lines.RemoveRange(0, lines.Count - 300);
			lines.Add(DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " " + text);
			File.WriteAllLines(file, lines.ToArray());
		} catch (Exception) { }
	}

	public static string Say(Dictionary<string, object> m, string key) {
		object v;
		return m != null && m.TryGetValue(key, out v) && v is string ? (string)v : "";
	}

	public static string Why(Exception e) {
		while (e.InnerException != null) e = e.InnerException;
		return e.Message;
	}
}

/* One connection to the server: whole messages, as text */
class Wire : IDisposable {
	readonly ClientWebSocket ws = new ClientWebSocket();
	readonly object one = new object();
	readonly JavaScriptSerializer json = new JavaScriptSerializer();
	readonly byte[] buf = new byte[16384];
	MemoryStream all = new MemoryStream();
	System.Threading.Tasks.Task<WebSocketReceiveResult> coming;

	public Wire(string url) {
		ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(30);
		using (CancellationTokenSource stop = new CancellationTokenSource(30000))
			ws.ConnectAsync(new Uri(url), stop.Token).GetAwaiter().GetResult();
	}

	public void Send(params string[] pairs) {
		Dictionary<string, object> m = new Dictionary<string, object>();
		for (int i = 0; i + 1 < pairs.Length; i += 2) m[pairs[i]] = pairs[i + 1];
		byte[] b = Encoding.UTF8.GetBytes(json.Serialize(m));
		lock (one) {
			using (CancellationTokenSource stop = new CancellationTokenSource(30000))
				ws.SendAsync(new ArraySegment<byte>(b), WebSocketMessageType.Text, true, stop.Token).GetAwaiter().GetResult();
		}
	}

	/* The next message; null when the other side ended it; one without anything in it when nothing
	   came within SECONDS. (The read that waits is kept for the next call: one that is given up
	   ends the whole connection.) */
	public Dictionary<string, object> Receive(int seconds) {
		Stopwatch waited = Stopwatch.StartNew();
		while (true) {
			if (coming == null) coming = ws.ReceiveAsync(new ArraySegment<byte>(buf), CancellationToken.None);
			int left = seconds * 1000 - (int)waited.ElapsedMilliseconds;
			if (left <= 0 || !coming.Wait(left)) return new Dictionary<string, object>();
			WebSocketReceiveResult r = coming.Result;
			coming = null;
			if (r.MessageType == WebSocketMessageType.Close) return null;
			all.Write(buf, 0, r.Count);
			if (all.Length > 1 << 20) throw new IOException("more than this program takes");
			if (!r.EndOfMessage) continue;
			byte[] whole = all.ToArray();
			all = new MemoryStream();
			if (r.MessageType != WebSocketMessageType.Text) return new Dictionary<string, object>();
			object got = json.DeserializeObject(Encoding.UTF8.GetString(whole));
			return got as Dictionary<string, object> ?? new Dictionary<string, object>();
		}
	}

	public void Dispose() {
		try {
			using (CancellationTokenSource stop = new CancellationTokenSource(2000))
				ws.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "", stop.Token).GetAwaiter().GetResult();
		} catch (Exception) { }
		ws.Dispose();
	}
}

/* The connection that waits: says this PC is there, and starts a session when one is opened */
static class Link {
	static string server = "", id = "", secret = "";
	static int busy;

	public static int Run() {
		bool mine;
		Mutex only = new Mutex(true, "Global\\HestiaShell", out mine);
		if (!mine) return 0;
		ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
		int pause = 5;
		while (true) {
			Stopwatch held = Stopwatch.StartNew();
			int end = 0;
			try { end = Once(); } catch (Exception e) { Program.Log("not connected: " + Program.Why(e)); }
			// again soon after a connection that held, less and less often when it does not
			pause = held.Elapsed.TotalMinutes >= 2 ? 5 : Math.Min(300, pause * 2);
			if (end != 0) pause = 600;		// refused, or the module is switched off: the agent takes it off
			Thread.Sleep((pause + new Random().Next(5)) * 1000);
		}
	}

	static bool Read() {
		try {
			server = File.ReadAllText(Path.Combine(Program.Dir, "server.txt")).Trim();
			string state = Environment.GetEnvironmentVariable("HESTIA_AGENT_STATE");
#if !TEST
			state = null;
#endif
			if (string.IsNullOrEmpty(state)) state = Path.Combine(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Hestia Agent"), "state.json");
			Dictionary<string, object> me = new JavaScriptSerializer().DeserializeObject(File.ReadAllText(state)) as Dictionary<string, object>;
			id = Program.Say(me, "id");
			secret = Program.Say(me, "secret");
			return server.StartsWith("http") && id != "" && secret != "";
		} catch (Exception) { return false; }
	}

	static string Address(string path) { return (server.StartsWith("https") ? "wss" : "ws") + server.Substring(server.IndexOf(':')) + "/mdm/remote/" + path; }

	static int Once() {
		if (!Read()) throw new IOException("the agent is not set up on this PC");
		using (Wire wire = new Wire(Address("shell-pc"))) {
			wire.Send("hello", "shell", "id", id, "secret", secret, "version", Program.Version);
			Stopwatch said = Stopwatch.StartNew(), heard = Stopwatch.StartNew();
			while (true) {
				Dictionary<string, object> m = wire.Receive(20);
				if (m == null) throw new IOException("the server ended the connection");
				if (m.Count > 0) heard.Restart();
				if (heard.Elapsed.TotalSeconds > 130) throw new IOException("nothing heard from the server for two minutes");
				if (Program.Say(m, "gone") == "yes") { Program.Log("the command shell is switched off for this PC"); return 9; }
				if (Program.Say(m, "error") != "") { Program.Log("the server said: " + Program.Say(m, "error")); return 1; }
				if (Program.Say(m, "ok") != "") Program.Log("connected");
				string word = Program.Say(m, "open");
				if (word.Length >= 20 && word.Length <= 64 && Interlocked.CompareExchange(ref busy, 1, 0) == 0) {
					// one session at a time
					string who = Clean(Program.Say(m, "who"), 40), to = Address("pipe");
					Thread t = new Thread(delegate() {
						try { new Session(to, word, who).Run(); }
						catch (Exception e) { Program.Log("the session stopped: " + Program.Why(e)); }
						finally { Interlocked.Exchange(ref busy, 0); }
					});
					t.IsBackground = true;
					t.Start();
				}
				if (said.Elapsed.TotalSeconds >= 40) { wire.Send("here", "yes"); said.Restart(); }
			}
		}
	}

	public static string Clean(string text, int most) {
		StringBuilder b = new StringBuilder();
		foreach (char c in text) if (char.IsLetterOrDigit(c) || " .@-_\\".IndexOf(c) >= 0) b.Append(c);
		string s = b.ToString().Trim();
		return s.Length > most ? s.Substring(0, most) : s;
	}
}

/* One session: the sign-in, then PowerShell as that person until either side ends it */
class Session {
	readonly string to, word, who;
	readonly string mark = "HESTIA-" + Hex(16) + "-DONE";
	readonly object flow = new object();
	readonly StringBuilder unsent = new StringBuilder();
	Wire wire;
	IntPtr token = IntPtr.Zero, profile = IntPtr.Zero;
	string name = "";
	Shell shell;
	Process notice;
	volatile bool over;

	public Session(string to, string word, string who) { this.to = to; this.word = word; this.who = who; }

	static string Hex(int n) {
		byte[] b = new byte[n];
		using (RandomNumberGenerator r = RandomNumberGenerator.Create()) r.GetBytes(b);
		return BitConverter.ToString(b).Replace("-", "").ToLowerInvariant();
	}

	public void Run() {
		using (wire = new Wire(to)) {
			wire.Send("pipe", word);
			try {
				if (!SignIn()) return;
				bool admin;
				token = Pc.Primary(token, out admin);
				profile = Pc.Profile(token, name);
				notice = Pc.Tell(who, name);
				shell = Begin();
				if (shell == null) { wire.Send("signed", "no", "why", "shell"); Program.Log("PowerShell could not be started as " + name); return; }
				Program.Log("a session began: " + (who == "" ? "an administrator" : who) + ", signed in as " + name);
				wire.Send("signed", "yes", "as", name, "admin", admin ? "yes" : "no", "notice", notice != null ? "yes" : "nobody", "at", shell.At);
				Thread watch = new Thread(Watch);
				watch.IsBackground = true;
				watch.Start();
				Talk();
			} finally {
				over = true;
				if (shell != null) shell.End();
				if (notice != null) { try { if (!notice.HasExited) notice.Kill(); } catch (Exception) { } }
				Pc.Leave(token, profile);
				Program.Log("the session ended");
			}
		}
	}

	/* asks for a user name and password of this PC until Windows takes them */
	bool SignIn() {
		for (int i = 0; i < Program.Tries; i++) {
			Dictionary<string, object> m = wire.Receive(300);
			if (m == null || Program.Say(m, "sign") != "yes") return false;	// ended, or nobody signed in within five minutes
			string user = Program.Say(m, "user").Trim();
			token = Pc.Check(user, Program.Say(m, "password"), out name);
			m.Clear();
			if (token != IntPtr.Zero) return true;
			Program.Log("a sign-in was refused by Windows");
			wire.Send("signed", "no", "why", i + 1 < Program.Tries ? "login" : "tries");
		}
		return false;
	}

	Shell Begin() {
		// (the first desktop is the one Windows documents for a program started for someone else from
		// a service; the others are there in case this Windows wants it differently)
		foreach (string desktop in new string[] { "", null, "winsta0\\default" }) {
			Shell s = Shell.Start(token, desktop, mark);
			if (s != null) return s;
		}
		return null;
	}

	/* what PowerShell says goes to the server in pieces, a few times a second */
	void Watch() {
		Stopwatch since = Stopwatch.StartNew();
		while (!over) {
			Thread.Sleep(60);
			string piece = null;
			lock (flow) {
				if (unsent.Length > 0) { piece = unsent.ToString(); unsent.Length = 0; }
			}
			try {
				if (piece != null) wire.Send("out", piece);
				if (notice != null && notice.HasExited && !over) {
					over = true;
					Program.Log("the person at the PC ended the session");
					wire.Send("ended", "stopped");
					shell.End();
					wire.Dispose();
					return;
				}
			} catch (Exception) { return; }
		}
	}

	void Flush() {
		string piece = null;
		lock (flow) {
			if (unsent.Length > 0) { piece = unsent.ToString(); unsent.Length = 0; }
		}
		if (piece != null) wire.Send("out", piece);
	}

	/* reads what one PowerShell says until it is gone: a line with the mark ends a command */
	void Listen(Shell s) {
		try {
			string line;
			while ((line = s.Out.ReadLine()) != null) {
				if (line.StartsWith(mark)) {
					Flush();
					wire.Send("done", "yes", "at", line.Substring(mark.Length).Trim());
					continue;
				}
				lock (flow) {
					// (a command that says very much is cut here: the rest of it is not kept in memory)
					if (unsent.Length < 400000) unsent.Append(line.Length > 4000 ? line.Substring(0, 4000) : line).Append('\n');
				}
			}
		} catch (Exception) { }
		if (!over && s == shell && !s.Stopped) {
			try { Flush(); wire.Send("ended", "exit"); wire.Dispose(); } catch (Exception) { }
		}
	}

	void Hear(Shell s) {
		Thread t = new Thread(delegate() { Listen(s); });
		t.IsBackground = true;
		t.Start();
	}

	void Talk() {
		Hear(shell);
		while (!over) {
			Dictionary<string, object> m;
			try { m = wire.Receive(60); } catch (Exception) { return; }
			if (m == null) return;
			string run = Program.Say(m, "run");
			if (run != "") {
				shell.Run(run, mark);
			} else if (Program.Say(m, "stop") == "yes") {
				// what runs is ended with its PowerShell, and a new one takes its place
				Shell old = shell, next;
				old.Stopped = true;
				old.End();
				next = Begin();
				if (next == null) { wire.Send("ended", "exit"); return; }
				shell = next;
				Hear(next);
				wire.Send("restarted", "yes", "at", next.At);
			}
		}
	}
}

/* Windows PowerShell as someone, fed through a pipe */
class Shell {
	public StreamReader Out;
	public string At = "";
	public volatile bool Stopped;
	Stream to;
	Process process;

	const string First = "$ProgressPreference = 'SilentlyContinue'; try { [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false } catch { }; $OutputEncoding = New-Object Text.UTF8Encoding $false; try { Set-Location -LiteralPath $env:USERPROFILE } catch { }; [Console]::Out.WriteLine('{0} ' + (Get-Location).Path)";
	const string Each = "try {{ . ([scriptblock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{0}')))) 2>&1 | Out-String -Stream -Width 200 }} catch {{ ($_ | Out-String).TrimEnd() }}; [Console]::Out.WriteLine('{1} ' + (Get-Location).Path)";

	/* started, and answering: or null */
	public static Shell Start(IntPtr token, string desktop, string mark) {
		Shell s = new Shell();
		try {
			string exe = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell\\v1.0\\powershell.exe");
			string line = "\"" + exe + "\" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command -";
			Stream from;
#if TEST
			ProcessStartInfo how = new ProcessStartInfo(exe, line.Substring(exe.Length + 3));
			how.UseShellExecute = false;
			how.CreateNoWindow = true;
			how.RedirectStandardInput = how.RedirectStandardOutput = true;
			s.process = Process.Start(how);
			s.to = s.process.StandardInput.BaseStream;
			from = s.process.StandardOutput.BaseStream;
#else
			s.process = Pc.Launch(token, line, desktop, out s.to, out from);
			if (s.process == null) return null;
#endif
			s.Out = new StreamReader(from, new UTF8Encoding(false));
			s.Write(First.Replace("{0}", mark));
			// it answers its first line within a few seconds, or it did not start as it should
			string first = null;
			Thread t = new Thread(delegate() {
				try {
					string l;
					while ((l = s.Out.ReadLine()) != null) if (l.TrimStart('\uFEFF').StartsWith(mark)) { first = l.TrimStart('\uFEFF'); return; }
				} catch (Exception) { }
			});
			t.IsBackground = true;
			t.Start();
			if (!t.Join(20000) || first == null) { s.End(); return null; }
			s.At = first.Substring(mark.Length).Trim();
			return s;
		} catch (Exception e) {
			Program.Log("PowerShell did not start: " + Program.Why(e));
			s.End();
			return null;
		}
	}

	void Write(string line) {
		byte[] b = Encoding.ASCII.GetBytes(line + "\n");
		lock (this) { to.Write(b, 0, b.Length); to.Flush(); }
	}

	public void Run(string text, string mark) {
		try { Write(string.Format(Each, Convert.ToBase64String(Encoding.UTF8.GetBytes(text)), mark)); } catch (Exception) { }
	}

	/* it ends with everything it started */
	public void End() {
		try {
			if (process != null && !process.HasExited) {
				ProcessStartInfo how = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "taskkill.exe"), "/PID " + process.Id + " /T /F");
				how.UseShellExecute = false;
				how.CreateNoWindow = true;
				using (Process p = Process.Start(how)) p.WaitForExit(10000);
				if (!process.HasExited) process.Kill();
			}
		} catch (Exception) { }
		try { if (to != null) to.Dispose(); } catch (Exception) { }
	}
}

/* The bar on the screen of whoever is at the PC */
class Notice : Form {
	public static int Run(string who, string name) {
		try {
			who = Encoding.UTF8.GetString(Convert.FromBase64String(who));
			name = Encoding.UTF8.GetString(Convert.FromBase64String(name));
		} catch (FormatException) { return 2; }
		Application.EnableVisualStyles();
		Application.Run(new Notice(Link.Clean(who, 40), Link.Clean(name, 60)));
		return 0;
	}

	Point grip;

	Notice(string who, string name) {
		float k;
		using (Graphics g = CreateGraphics()) k = g.DpiX / 96f;
		Text = "A command shell is open on this PC";
		FormBorderStyle = FormBorderStyle.None;
		ShowInTaskbar = false;
		TopMost = true;
		StartPosition = FormStartPosition.Manual;
		BackColor = Color.FromArgb(176, 24, 32);
		Label words = new Label();
		words.Text = (who == "" ? "An administrator" : who) + " has a command shell open on this PC" + (name == "" ? "" : ", signed in as " + name);
		words.ForeColor = Color.White;
		words.Font = new Font("Segoe UI", 14 * k, GraphicsUnit.Pixel);
		words.AutoSize = true;
		words.Location = new Point((int)(16 * k), (int)(10 * k));
		Button stop = new Button();
		stop.Text = "End it";
		stop.Font = new Font("Segoe UI Semibold", 13 * k, GraphicsUnit.Pixel);
		stop.BackColor = Color.White;
		stop.ForeColor = Color.FromArgb(20, 24, 31);
		stop.FlatStyle = FlatStyle.Flat;
		stop.Size = new Size((int)(84 * k), (int)(28 * k));
		stop.Click += delegate { Close(); };
		Controls.Add(words);
		Controls.Add(stop);
		stop.Location = new Point((int)(32 * k) + words.PreferredSize.Width, (int)(6 * k));
		ClientSize = new Size(stop.Right + (int)(8 * k), (int)(40 * k));
		Rectangle at = Screen.PrimaryScreen.WorkingArea;
		Location = new Point(at.X + (at.Width - Width) / 2, at.Y);
		// it can be moved out of the way, but never off the screen
		foreach (Control c in new Control[] { this, words }) {
			c.MouseDown += delegate(object o, MouseEventArgs e) { grip = e.Location; };
			c.MouseMove += delegate(object o, MouseEventArgs e) {
				if (e.Button != MouseButtons.Left) return;
				Rectangle a = Screen.FromPoint(Cursor.Position).WorkingArea;
				Location = new Point(Math.Max(a.Left, Math.Min(Left + e.X - grip.X, a.Right - Width)), Math.Max(a.Top, Math.Min(Top + e.Y - grip.Y, a.Bottom - Height)));
			};
		}
		System.Windows.Forms.Timer top = new System.Windows.Forms.Timer();
		top.Interval = 2000;
		top.Tick += delegate { TopMost = false; TopMost = true; };
		top.Start();
	}
	protected override bool ShowWithoutActivation { get { return true; } }
	protected override CreateParams CreateParams {
		get {
			CreateParams p = base.CreateParams;
			p.ExStyle |= 0x08000000 | 0x80 | 0x8;	// never takes the keyboard, not in Alt+Tab, on top
			return p;
		}
	}
}

/* What Windows is asked */
static class Pc {
	/* Windows checks the user name and password: the sign-in it gives, or nothing */
	public static IntPtr Check(string user, string password, out string name) {
		name = "";
#if TEST
		name = Environment.UserDomainName + "\\" + Environment.UserName;
		return password == "test-only" && user != "" ? new IntPtr(1) : IntPtr.Zero;
#else
		if (user == "" || password == "") return IntPtr.Zero;
		IntPtr token = IntPtr.Zero;
		int cut = user.IndexOf('\\');
		List<string[]> ways = new List<string[]>();
		if (cut > 0) ways.Add(new string[] { user.Substring(cut + 1), user.Substring(0, cut) });
		else if (user.IndexOf('@') > 0) { ways.Add(new string[] { user, null }); ways.Add(new string[] { user, "MicrosoftAccount" }); }
		else ways.Add(new string[] { user, "." });
		// (2: as someone who signs in at the PC itself, which is what a shell of their own is)
		foreach (string[] w in ways) if (LogonUser(w[0], w[1], password, 2, 0, out token)) break;
		if (token == IntPtr.Zero) return IntPtr.Zero;
		try { using (WindowsIdentity id = new WindowsIdentity(token)) name = id.Name; } catch (Exception) { name = user; }
		return token;
#endif
	}

	/* The sign-in as a program can be started with it. An administrator's comes in two halves, of
	   which Windows gives the lesser: the other one is taken, so that the shell is an administrator's. */
	public static IntPtr Primary(IntPtr token, out bool admin) {
		admin = false;
#if TEST
		return token;
#else
		IntPtr kind, linked, use = token, made;
		int n;
		if (GetTokenInformation(token, 18, out kind, 4, out n) && (kind.ToInt64() & 0xffffffff) == 3 && GetTokenInformation(token, 19, out linked, IntPtr.Size, out n)) use = linked;
		if (!DuplicateTokenEx(use, 0x02000000, IntPtr.Zero, 2, 1, out made)) made = IntPtr.Zero;
		if (use != token) CloseHandle(use);
		if (made == IntPtr.Zero) return token;
		CloseHandle(token);
		try { using (WindowsIdentity id = new WindowsIdentity(made)) admin = new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator); } catch (Exception) { }
		return made;
#endif
	}

	/* their own settings and folders, loaded as when they sign in */
	public static IntPtr Profile(IntPtr token, string name) {
#if TEST
		return IntPtr.Zero;
#else
		ProfileInfo p = new ProfileInfo();
		p.Size = Marshal.SizeOf(p);
		p.Flags = 1;
		p.User = name.Substring(name.IndexOf('\\') + 1);
		return LoadUserProfile(token, ref p) ? p.Profile : IntPtr.Zero;
#endif
	}

	public static void Leave(IntPtr token, IntPtr profile) {
#if !TEST
		if (profile != IntPtr.Zero) UnloadUserProfile(token, profile);
		if (token != IntPtr.Zero) CloseHandle(token);
#endif
	}

#if !TEST
	/* a program as that sign-in, without a window, fed and heard through pipes */
	public static Process Launch(IntPtr token, string line, string desktop, out Stream to, out Stream from) {
		to = from = null;
		IntPtr inRead, inWrite, outRead, outWrite, world = IntPtr.Zero;
		SecAttr open = new SecAttr();
		open.Size = Marshal.SizeOf(open);
		open.Inherit = true;
		if (!CreatePipe(out inRead, out inWrite, ref open, 0)) return null;
		if (!CreatePipe(out outRead, out outWrite, ref open, 0)) { CloseHandle(inRead); CloseHandle(inWrite); return null; }
		// (our ends stay ours)
		SetHandleInformation(inWrite, 1, 0);
		SetHandleInformation(outRead, 1, 0);
		try {
			CreateEnvironmentBlock(out world, token, false);
			StartupInfo how = new StartupInfo();
			how.Size = Marshal.SizeOf(how);
			how.Desktop = desktop;
			how.Flags = 0x100;
			how.In = inRead;
			how.Out = how.Err = outWrite;
			ProcessInfo made;
			if (!CreateProcessAsUser(token, null, new StringBuilder(line), IntPtr.Zero, IntPtr.Zero, true, 0x08000000 | 0x400, world, Environment.SystemDirectory, ref how, out made)) {
				Program.Log("Windows did not start PowerShell (" + Marshal.GetLastWin32Error() + ")");
				CloseHandle(inWrite); CloseHandle(outRead);
				return null;
			}
			to = new FileStream(new SafeFileHandle(inWrite, true), FileAccess.Write, 4096, false);
			from = new FileStream(new SafeFileHandle(outRead, true), FileAccess.Read, 4096, false);
			try { Process p = Process.GetProcessById(made.Id); IntPtr kept = p.Handle; return p; }
			catch (ArgumentException) { return null; }
			finally { CloseHandle(made.Process); CloseHandle(made.Thread); }
		} finally {
			if (world != IntPtr.Zero) DestroyEnvironmentBlock(world);
			CloseHandle(inRead);
			CloseHandle(outWrite);
		}
	}
#endif

	/* the bar, for whoever is signed in at the PC: null when nobody is */
	public static Process Tell(string who, string name) {
		string exe = Assembly.GetExecutingAssembly().Location;
		string line = "\"" + exe + "\" --notice " + Convert.ToBase64String(Encoding.UTF8.GetBytes(who == "" ? " " : who)) + " " + Convert.ToBase64String(Encoding.UTF8.GetBytes(name == "" ? " " : name));
#if TEST
		if (Environment.GetEnvironmentVariable("HESTIA_SHELL_NOTICE") != "yes") return null;
		ProcessStartInfo plain = new ProcessStartInfo(exe, line.Substring(exe.Length + 3));
		plain.UseShellExecute = false;
		return Process.Start(plain);
#else
		IntPtr token, world = IntPtr.Zero;
		int at = Seat();
		if (at < 0 || !WTSQueryUserToken(at, out token)) return null;
		try {
			CreateEnvironmentBlock(out world, token, false);
			StartupInfo how = new StartupInfo();
			how.Size = Marshal.SizeOf(how);
			how.Desktop = "winsta0\\default";
			ProcessInfo made;
			if (!CreateProcessAsUser(token, exe, new StringBuilder(line), IntPtr.Zero, IntPtr.Zero, false, 0x400, world, Environment.SystemDirectory, ref how, out made)) return null;
			try { Process p = Process.GetProcessById(made.Id); IntPtr kept = p.Handle; return p; }
			catch (ArgumentException) { return null; }
			finally { CloseHandle(made.Process); CloseHandle(made.Thread); }
		} finally {
			if (world != IntPtr.Zero) DestroyEnvironmentBlock(world);
			CloseHandle(token);
		}
#endif
	}

#if !TEST
	/* where someone is signed in: at the PC's own screen, else another session that is in use */
	static int Seat() {
		IntPtr list;
		int count, own = WTSGetActiveConsoleSessionId(), found = -1;
		if (!WTSEnumerateSessions(IntPtr.Zero, 0, 1, out list, out count)) return -1;
		try {
			int size = Marshal.SizeOf(typeof(SessionInfo));
			for (int i = 0; i < count; i++) {
				SessionInfo s = (SessionInfo)Marshal.PtrToStructure(new IntPtr(list.ToInt64() + i * size), typeof(SessionInfo));
				if (s.State != 0 || s.Id == 0) continue;	// 0: in use
				if (found < 0 || s.Id == own) found = s.Id;
			}
		} finally { WTSFreeMemory(list); }
		return found;
	}

	[StructLayout(LayoutKind.Sequential)] struct SecAttr { public int Size; public IntPtr Descriptor; public bool Inherit; }
	[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct StartupInfo { public int Size; public string Reserved, Desktop, Title; public int X, Y, XSize, YSize, XChars, YChars, Fill, Flags; public short Show, Reserved2; public IntPtr Reserved3, In, Out, Err; }
	[StructLayout(LayoutKind.Sequential)] struct ProcessInfo { public IntPtr Process, Thread; public int Id, ThreadId; }
	[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct ProfileInfo { public int Size, Flags; public string User, Path, Default, Server, Policy; public IntPtr Profile; }
	[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct SessionInfo { public int Id; public string Station; public int State; }

	[DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
	[DllImport("kernel32.dll")] static extern int WTSGetActiveConsoleSessionId();
	[DllImport("kernel32.dll", SetLastError = true)] static extern bool CreatePipe(out IntPtr read, out IntPtr write, ref SecAttr how, int size);
	[DllImport("kernel32.dll", SetLastError = true)] static extern bool SetHandleInformation(IntPtr h, int mask, int flags);
	[DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "WTSEnumerateSessionsW")] static extern bool WTSEnumerateSessions(IntPtr server, int zero, int version, out IntPtr list, out int count);
	[DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr p);
	[DllImport("wtsapi32.dll", SetLastError = true)] static extern bool WTSQueryUserToken(int id, out IntPtr token);
	[DllImport("userenv.dll")] static extern bool CreateEnvironmentBlock(out IntPtr world, IntPtr token, bool inherit);
	[DllImport("userenv.dll")] static extern bool DestroyEnvironmentBlock(IntPtr world);
	[DllImport("userenv.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "LoadUserProfileW")] static extern bool LoadUserProfile(IntPtr token, ref ProfileInfo p);
	[DllImport("userenv.dll", SetLastError = true)] static extern bool UnloadUserProfile(IntPtr token, IntPtr profile);
	[DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "LogonUserW")] static extern bool LogonUser(string user, string domain, string password, int kind, int provider, out IntPtr token);
	[DllImport("advapi32.dll", SetLastError = true)] static extern bool GetTokenInformation(IntPtr token, int what, out IntPtr value, int size, out int needed);
	[DllImport("advapi32.dll", SetLastError = true)] static extern bool DuplicateTokenEx(IntPtr token, uint access, IntPtr attrs, int level, int type, out IntPtr made);
	[DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "CreateProcessAsUserW")] static extern bool CreateProcessAsUser(IntPtr token, string exe, StringBuilder line, IntPtr a, IntPtr b, bool inherit, int flags, IntPtr world, string folder, ref StartupInfo how, out ProcessInfo made);
#endif
}

}
