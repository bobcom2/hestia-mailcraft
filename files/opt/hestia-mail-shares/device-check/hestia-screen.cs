// HestiaCP: shares the screen of a Windows PC that belongs to the organization, while the person at it
// goes on using it. hestia-desktop.ps1 puts this source on the PC when it is set up and builds it there
// (%ProgramFiles%\Hestia Screen Sharing), with the compiler that comes with Windows.
//
// It runs only while an administrator has a session open in the security dashboard, in two parts:
//
//   Gate    as Windows' system account. It opens the way to the server, asks for a user name and password
//           of this PC and has Windows check them. Only an administrator of the PC, someone who may use
//           Remote Desktop on it, or the person who is signed in gets further. It never sees the screen.
//   Sharer  as the person who is signed in, with their rights and no more, started once the password was
//           right. It shows a bar with who is connected and a button that ends it, sends pictures of the
//           screen while that bar is there, and passes on the mouse and the keys. It has no connection of
//           its own: everything goes through the Gate. It saves nothing.
//
// What Windows itself protects can't be reached this way: the lock screen and questions that ask for an
// administrator are not seen, and a program that runs as administrator is seen, but takes no mouse or
// keys from here. Windows' Remote Desktop is there for those.
// A part of the screen in which a film runs goes as H.264, made by the encoder that comes with Windows;
// the rest, and all of it in a browser that can't play that, goes as pictures of what changed.
// To the browser it speaks VNC (RFC 6143); the user name and password come encrypted (Diffie-Hellman).
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Net.WebSockets;
using System.Numerics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

[assembly: AssemblyTitle("Hestia screen sharing")]
[assembly: AssemblyProduct("Hestia screen sharing")]
[assembly: AssemblyDescription("Shares this screen with an administrator while a session is open")]
[assembly: AssemblyVersion("3.0.0.0")]

namespace Hestia {

static class Program {
	public const string Pipe = "HestiaScreen";
	public const int Stopped = 7;	// the person at the PC ended it

	[STAThread]
	static int Main(string[] args) {
		try {
			if (args.Length == 1 && args[0] == "--gate") return Gate.Run(new StreamReader(Console.OpenStandardInput(), new UTF8Encoding(false)));
			if (args.Length == 1 && args[0] == "--screen") return Sharer.Run();
			return 2;
		} catch (Exception e) {
			Trace.WriteLine(e);
			return 1;
		}
	}

	public static byte[] Exact(Func<byte[], int, int, int> read, int n) {
		byte[] b = new byte[n];
		for (int at = 0; at < n;) {
			int got = read(b, at, n - at);
			if (got <= 0) throw new EndOfStreamException();
			at += got;
		}
		return b;
	}
	public static void Put16(Stream s, int v) { s.WriteByte((byte)(v >> 8)); s.WriteByte((byte)v); }
	public static void Put32(Stream s, int v) { Put16(s, v >> 16); Put16(s, v); }
	public static int Get16(byte[] b, int at) { return b[at] << 8 | b[at + 1]; }
	public static uint Get32(byte[] b, int at) { return (uint)Get16(b, at) << 16 | (uint)Get16(b, at + 2); }
}

/* ------------------------------------------------------------------ the gate */

/* The way to the server, a websocket: bytes, and now and then a word about how things stand. */
class Far {
	readonly ClientWebSocket ws = new ClientWebSocket();
	readonly byte[] buf = new byte[65536];
	readonly object writing = new object();
	int at, have;

	public Far(Uri uri) {
		ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(30);
		if (!ws.ConnectAsync(uri, CancellationToken.None).Wait(20000)) throw new TimeoutException();
	}
	public int Read(byte[] b, int o, int n) {
		while (at == have) {
			WebSocketReceiveResult r = ws.ReceiveAsync(new ArraySegment<byte>(buf), CancellationToken.None).GetAwaiter().GetResult();
			if (r.MessageType == WebSocketMessageType.Close) return 0;
			if (r.MessageType == WebSocketMessageType.Binary) { at = 0; have = r.Count; }
		}
		n = Math.Min(n, have - at);
		Buffer.BlockCopy(buf, at, b, o, n);
		at += n;
		return n;
	}
	public void Write(byte[] b, int o, int n) { Send(b, o, n, WebSocketMessageType.Binary); }
	public void Write(MemoryStream m) { byte[] b = m.ToArray(); Write(b, 0, b.Length); }
	public void Say(string json) { byte[] b = Encoding.UTF8.GetBytes(json); Send(b, 0, b.Length, WebSocketMessageType.Text); }
	void Send(byte[] b, int o, int n, WebSocketMessageType kind) {
		lock (writing) ws.SendAsync(new ArraySegment<byte>(b, o, n), kind, true, CancellationToken.None).GetAwaiter().GetResult();
	}
	public void Cut() { try { ws.Abort(); } catch (Exception) { } }
	public void Close() {
		try { lock (writing) ws.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "", CancellationToken.None).Wait(2000); } catch (Exception) { }
		// (what was said last is read there before the connection goes)
		Thread.Sleep(300);
		ws.Dispose();
	}
}

/* Someone signed in at this PC. */
class Session {
	public int Id;
	public SecurityIdentifier User;
}

static class Gate {
	/* the 2048-bit group of RFC 3526 */
	const string Prime = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437" +
		"4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05" +
		"98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
		"E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF";
	const int Size = 256;

	/* ORDER, from the helper: the address, the one-time word for it, and who wants to see the screen */
	public static int Run(TextReader order) {
		ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
		Uri uri = new Uri(order.ReadLine());
		string word = order.ReadLine(), who = order.ReadLine() ?? "";
		Far far = new Far(uri);
		using (System.Threading.Timer late = new System.Threading.Timer(delegate { far.Cut(); }, null, 90000, Timeout.Infinite)) {
			Session s = Pc.Find();
			if (s == null) {
				far.Say("{\"pipe\":\"" + word + "\",\"failed\":\"nobody\"}");
				far.Close();
				return 0;
			}
			far.Say("{\"pipe\":\"" + word + "\"}");
			string no = SignIn(far, s);
			if (no == "login") Thread.Sleep(1000);	// nobody guesses fast
			if (no == "") {
				using (NamedPipeServerStream pipe = Open(s)) {
					Process sharer = pipe == null ? null : Start(pipe, s, who);
					if (sharer != null) {
						late.Change(Timeout.Infinite, Timeout.Infinite);
						far.Write(new byte[4], 0, 4);
						bool stopped = Join(far, pipe, sharer);
						if (stopped) far.Say("{\"ended\":\"stopped\"}");
						far.Close();
						return 0;
					}
				}
				no = "start";
			}
			MemoryStream m = new MemoryStream();
			Program.Put32(m, 1);
			Program.Put32(m, no.Length);
			m.Write(Encoding.ASCII.GetBytes(no), 0, no.Length);
			far.Write(m);
			far.Close();
			return 0;
		}
	}

	static byte[] Bytes(BigInteger v) {
		byte[] little = v.ToByteArray(), big = new byte[Size];
		for (int i = 0; i < Size && i < little.Length; i++) big[Size - 1 - i] = little[i];
		return big;
	}
	static BigInteger Number(byte[] big) {
		byte[] little = new byte[big.Length + 1];	// (one more: never taken for a negative one)
		for (int i = 0; i < big.Length; i++) little[i] = big[big.Length - 1 - i];
		return new BigInteger(little);
	}
	static string Text(byte[] b, int at) {
		int n = 0;
		while (n < 64 && b[at + n] != 0) n++;
		return Encoding.UTF8.GetString(b, at, n);
	}

	/* "" when the user name and password are right, or why not in a word */
	static string SignIn(Far far, Session s) {
		byte[] hello = Encoding.ASCII.GetBytes("RFB 003.008\n");
		far.Write(hello, 0, hello.Length);
		if (Encoding.ASCII.GetString(Program.Exact(far.Read, 12)) != "RFB 003.008\n") throw new InvalidDataException();
		far.Write(new byte[] { 1, 30 }, 0, 2);
		if (Program.Exact(far.Read, 1)[0] != 30) throw new InvalidDataException();
		byte[] raw = new byte[Size];
		using (RandomNumberGenerator g = RandomNumberGenerator.Create()) g.GetBytes(raw);
		raw[0] &= 0x7f;
		BigInteger p = Number(Hex(Prime)), mine = Number(raw);
		MemoryStream m = new MemoryStream();
		Program.Put16(m, 2);
		Program.Put16(m, Size);
		m.Write(Bytes(p), 0, Size);
		m.Write(Bytes(BigInteger.ModPow(2, mine, p)), 0, Size);
		far.Write(m);
		byte[] sealed_ = Program.Exact(far.Read, 128);
		BigInteger theirs = Number(Program.Exact(far.Read, Size));
		if (theirs <= 1 || theirs >= p - 1) return "login";
		byte[] open;
		using (MD5 md5 = MD5.Create())
		using (Aes aes = Aes.Create()) {
			aes.Mode = CipherMode.ECB;
			aes.Padding = PaddingMode.None;
			aes.Key = md5.ComputeHash(Bytes(BigInteger.ModPow(theirs, mine, p)));
			using (ICryptoTransform t = aes.CreateDecryptor()) open = t.TransformFinalBlock(sealed_, 0, 128);
		}
		string user = Text(open, 0).Trim(), password = Text(open, 64);
		Array.Clear(open, 0, open.Length);
		return user == "" || password == "" ? "login" : Pc.Check(user, password, s);
	}
	static byte[] Hex(string h) {
		byte[] b = new byte[h.Length / 2];
		for (int i = 0; i < b.Length; i++) b[i] = Convert.ToByte(h.Substring(2 * i, 2), 16);
		return b;
	}

	/* The pipe to the sharer: for this account and the person who is signed in, and nobody who made one
	   of that name before gets to answer for it (a first and only instance) */
	static NamedPipeServerStream Open(Session s) {
		PipeSecurity who = new PipeSecurity();
		who.AddAccessRule(new PipeAccessRule(WindowsIdentity.GetCurrent().User, PipeAccessRights.FullControl, AccessControlType.Allow));
		who.AddAccessRule(new PipeAccessRule(s.User, PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize, AccessControlType.Allow));
		for (int i = 0; i < 20; i++) {
			try { return new NamedPipeServerStream(Program.Pipe, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 65536, 65536, who); }
			catch (IOException) { }
			catch (UnauthorizedAccessException) { }
			Thread.Sleep(250);	// the session before this one is still ending
		}
		return null;
	}

	static Process Start(NamedPipeServerStream pipe, Session s, string who) {
		IAsyncResult comes = pipe.BeginWaitForConnection(null, null);
		Process sharer = Pc.Launch(s);
		if (sharer == null) return null;
		uint id;
		// (the one that was started, and no other program of the same person)
		if (!comes.AsyncWaitHandle.WaitOne(20000)) { End(sharer); return null; }
		pipe.EndWaitForConnection(comes);
		if (!Pc.GetNamedPipeClientProcessId(pipe.SafePipeHandle.DangerousGetHandle(), out id) || id != sharer.Id) { End(sharer); return null; }
		byte[] b = Encoding.UTF8.GetBytes(who.Replace("\n", " ") + "\n");
		pipe.Write(b, 0, b.Length);
		return sharer;
	}
	static void End(Process p) { try { p.Kill(); } catch (Exception) { } }

	/* Bytes both ways until either side ends it. True when the person at the PC did */
	static bool Join(Far far, NamedPipeServerStream pipe, Process sharer) {
		Thread down = new Thread(delegate() {
			byte[] b = new byte[65536];
			try { for (int n; (n = far.Read(b, 0, b.Length)) > 0;) pipe.Write(b, 0, n); } catch (Exception) { }
			try { pipe.Close(); } catch (Exception) { }
		});
		down.IsBackground = true;
		down.Start();
		byte[] u = new byte[65536];
		try { for (int n; (n = pipe.Read(u, 0, u.Length)) > 0;) far.Write(u, 0, n); } catch (Exception) { }
		if (!sharer.WaitForExit(5000)) { End(sharer); return false; }
		return sharer.ExitCode == Program.Stopped;
	}
}

/* ------------------------------------------------------------------ the sharer */

static class Sharer {
	public static int Run() {
		Pc.Sharp();
		using (NamedPipeClientStream pipe = new NamedPipeClientStream(".", Program.Pipe, PipeAccessRights.ReadWrite, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification, HandleInheritability.None)) {
			pipe.Connect(5000);
			if (!Pc.Trusted(pipe)) return 1;
			List<byte> line = new List<byte>();
			for (byte c; (c = Program.Exact(pipe.Read, 1)[0]) != 10 && line.Count < 400;) line.Add(c);
			Application.EnableVisualStyles();
			using (Bar bar = new Bar(Encoding.UTF8.GetString(line.ToArray()))) {
				Rfb rfb = new Rfb(pipe, bar);
				bar.Shown += delegate { rfb.Start(); };
				Application.Run(bar);
				rfb.Stop();
				return bar.Code;
			}
		}
	}
}

/* What the person at the PC sees for as long as it lasts. */
class Bar : Form {
	public int Code = Program.Stopped;	// closed in any other way than by the end of the session
	Point grip;

	public Bar(string who) {
		float k = Pc.Scale();
		Text = "Your screen is shared";
		FormBorderStyle = FormBorderStyle.None;
		ShowInTaskbar = false;
		TopMost = true;
		StartPosition = FormStartPosition.Manual;
		BackColor = Color.FromArgb(176, 24, 32);
		Label words = new Label();
		words.Text = (who == "" ? "An administrator" : who) + " can see and use this screen";
		words.ForeColor = Color.White;
		words.Font = new Font("Segoe UI", 14 * k, GraphicsUnit.Pixel);
		words.AutoSize = true;
		words.Location = new Point((int)(16 * k), (int)(10 * k));
		Button stop = new Button();
		stop.Text = "Stop sharing";
		stop.Font = new Font("Segoe UI Semibold", 13 * k, GraphicsUnit.Pixel);
		stop.BackColor = Color.White;
		stop.ForeColor = Color.FromArgb(20, 24, 31);
		stop.FlatStyle = FlatStyle.Flat;
		stop.Size = new Size((int)(112 * k), (int)(28 * k));
		stop.Click += delegate { Close(); };
		Controls.Add(words);
		Controls.Add(stop);
		int wide = words.PreferredSize.Width;
		stop.Location = new Point((int)(32 * k) + wide, (int)(6 * k));
		ClientSize = new Size(stop.Right + (int)(8 * k), (int)(40 * k));
		Rectangle at = Screen.PrimaryScreen.WorkingArea;
		Location = new Point(at.X + (at.Width - Width) / 2, at.Y);
		// it can be moved out of the way, but never off the screen
		foreach (Control c in new Control[] { this, words }) {
			c.MouseDown += delegate(object o, MouseEventArgs e) { grip = e.Location; };
			c.MouseMove += delegate(object o, MouseEventArgs e) { if (e.Button == MouseButtons.Left) Put(Left + e.X - grip.X, Top + e.Y - grip.Y); };
		}
		System.Windows.Forms.Timer top = new System.Windows.Forms.Timer();
		top.Interval = 500;
		top.Tick += delegate { Pc.OnTop(this); Pc.Caps = Control.IsKeyLocked(Keys.CapsLock); };
		top.Start();
	}
	void Put(int x, int y) {
		Rectangle a = Screen.FromPoint(Cursor.Position).WorkingArea;
		Location = new Point(Math.Max(a.Left, Math.Min(x, a.Right - Width)), Math.Max(a.Top, Math.Min(y, a.Bottom - Height)));
	}
	protected override bool ShowWithoutActivation { get { return true; } }
	protected override CreateParams CreateParams {
		get {
			CreateParams p = base.CreateParams;
			p.ExStyle |= 0x08000000 | 0x80 | 0x8;	// never takes the keyboard, not in Alt+Tab, on top
			return p;
		}
	}
	public void Finish() { Later(delegate { Code = 0; Close(); }); }
	public void Later(MethodInvoker what) { try { BeginInvoke(what); } catch (InvalidOperationException) { } }
}

/* A picture of a screen, in memory: 4 bytes a point, as Windows draws them. */
class Canvas : IDisposable {
	public readonly int W, H;
	public readonly IntPtr Dc, Bits;
	readonly IntPtr map, before;
	public Canvas(int w, int h) {
		W = w;
		H = h;
		Dc = Pc.CreateCompatibleDC(IntPtr.Zero);
		Pc.BitmapInfo i = new Pc.BitmapInfo();
		i.Size = 40;
		i.Width = w;
		i.Height = -h;	// the top line first
		i.Planes = 1;
		i.BitCount = 32;
		map = Pc.CreateDIBSection(Dc, ref i, 0, out Bits, IntPtr.Zero, 0);
		if (map == IntPtr.Zero) throw new Win32Exception();
		before = Pc.SelectObject(Dc, map);
	}
	public Bitmap Part(Rectangle r) { return new Bitmap(r.Width, r.Height, W * 4, PixelFormat.Format32bppRgb, Bits + r.Y * W * 4 + r.X * 4); }
	public void Dispose() {
		Pc.SelectObject(Dc, before);
		Pc.DeleteObject(map);
		Pc.DeleteDC(Dc);
	}
}

/* What the browser's VNC client is told and asks for. */
class Rfb {
	const int Tile = 64;
	const uint NextScreen = 0x0100F8E1, GiveClipboard = 0x0100F8E2;	// (two of the private characters of Unicode)
	readonly Stream far;
	readonly Bar bar;
	readonly Hands hands = new Hands();
	readonly object writing = new object(), asking = new object();
	readonly ImageCodecInfo jpeg = Array.Find(ImageCodecInfo.GetImageEncoders(), delegate(ImageCodecInfo c) { return c.MimeType == "image/jpeg"; });
	readonly Stopwatch clock = Stopwatch.StartNew();
	readonly Flow flow = new Flow();
	volatile bool over, asked, whole, resizes, films, steady, small;	// STEADY: it takes pictures without asking for each. SMALL: it is a phone
	Film film;	// the part of the screen that goes as one
	Task leaving = Task.FromResult(0);	// a film's picture is made and sent while the next one is taken
	volatile bool broke;
	volatile int which;
	volatile Rectangle[] screens = Pc.Screens();

	public Rfb(Stream far, Bar bar) {
		this.far = far;
		this.bar = bar;
	}
	public void Start() {
		foreach (ThreadStart t in new ThreadStart[] { Listen, Draw }) {
			Thread one = new Thread(t);
			one.IsBackground = true;
			one.Start();
		}
	}
	public void Stop() {
		over = true;
		hands.LetGo();
		lock (asking) Monitor.PulseAll(asking);
	}
	void Send(MemoryStream m) {
		byte[] b = m.ToArray();
		lock (writing) far.Write(b, 0, b.Length);
	}
	byte[] Take(int n) { return Program.Exact(far.Read, n); }

	/* the screen that is shown now */
	Rectangle At() {
		Rectangle[] all = screens;
		return all[which % all.Length];
	}

	void Listen() {
		try {
			Take(1);
			Rectangle first = At();
			byte[] name = Encoding.UTF8.GetBytes(Environment.MachineName + "|" + screens.Length);
			MemoryStream m = new MemoryStream();
			Program.Put16(m, first.Width);
			Program.Put16(m, first.Height);
			m.Write(new byte[] { 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0 }, 0, 16);
			Program.Put32(m, name.Length);
			m.Write(name, 0, name.Length);
			Send(m);
			while (!over) {
				byte[] b;
				switch (Take(1)[0]) {
					case 0: Take(19); break;
					case 2:
						b = Take(Program.Get16(Take(3), 1) * 4);
						bool fences = false, flows = false;
						for (int i = 0; i < b.Length; i += 4) switch ((int)Program.Get32(b, i)) {
							case -223: resizes = true; break;
							case 50: films = true; break;
							case -312: fences = true; break;
							// (how good the picture should be, 0 to 9: a phone asks for less)
							case -32: case -31: case -30: case -29: case -28: small = true; break;
							case -313: flows = true; break;
						}
						// (what it is told here is that it may ask for that)
						if (fences && flows && !steady) { MemoryStream may = new MemoryStream(); may.WriteByte(150); Send(may); }
						break;
					case 3:
						b = Take(9);
						lock (asking) {
							asked = true;
							if (b[0] == 0) whole = true;
							Monitor.PulseAll(asking);
						}
						break;
					case 4:
						b = Take(7);
						uint key = Program.Get32(b, 3);
						if (key == NextScreen) { if (b[0] != 0) which = (which + 1) % screens.Length; }
						else if (key == GiveClipboard) { if (b[0] != 0) bar.Later(Give); }
						else hands.Key(key, b[0] != 0);
						break;
					case 5:
						b = Take(5);
						Rectangle at = At();
						hands.Mouse(b[0], at.X + Math.Min(Program.Get16(b, 1), at.Width - 1), at.Y + Math.Min(Program.Get16(b, 3), at.Height - 1));
						break;
					case 6:
						uint n = Program.Get32(Take(7), 3);
						if (n > 1 << 20) throw new InvalidDataException();
						b = Take((int)n);
						// (the page puts a 1 before text in UTF-8: VNC's own is Latin only)
						string text = b.Length > 0 && b[0] == 1 ? Encoding.UTF8.GetString(b, 1, b.Length - 1) : Encoding.GetEncoding(28591).GetString(b);
						if (text != "") bar.Later(delegate { try { Clipboard.SetText(text); } catch (ExternalException) { } });
						break;
					case 150:
						b = Take(9);
						MemoryStream hello = new MemoryStream();
						Ask(hello);	// (on its own: how long the way there and back takes)
						Send(hello);
						lock (asking) { steady = b[0] != 0; Monitor.PulseAll(asking); }
						break;
					case 248:
						b = Take(Take(8)[7]);
						if (b.Length != 4) break;
						lock (asking) { flow.Back((int)Program.Get32(b, 0), clock.ElapsedMilliseconds); Monitor.PulseAll(asking); }
						break;
					default: throw new InvalidDataException();
				}
			}
		} catch (Exception e) { Trace.WriteLine(e); }
		End();
	}
	void End() {
		if (over) return;
		Stop();
		bar.Finish();
	}

	/* This PC's clipboard, only when it is asked for */
	void Give() {
		string text = "";
		try { text = Clipboard.GetText(); } catch (ExternalException) { }
		byte[] b = Encoding.UTF8.GetBytes(text);
		if (b.Length > 1 << 20) b = new byte[0];
		MemoryStream m = new MemoryStream();
		Program.Put32(m, 3 << 24);
		Program.Put32(m, b.Length + 1);
		m.WriteByte(1);
		m.Write(b, 0, b.Length);
		ThreadPool.QueueUserWorkItem(delegate { try { Send(m); } catch (Exception) { } });
	}

	/* The screen: what changed since the picture before, in tiles. Where much changes, quick and rough;
	   a tile that then stays as it is comes again, sharp. Where it keeps changing, as in a film, that
	   part of the screen goes as one until it is still again. */
	void Draw() {
		Canvas now = null, last = null;
		long[,] rough = null;	// since when a tile is there in the rough only (0: it is sharp)
		long[,] since = null, moved = null;	// a tile that keeps changing: from when, when last, and how often
		int[,] times = null;
		long looked = 0, before = 0, made = 0, alive = 0, fits = 0;
		int failed = 0;
		try {
			while (!over) {
				lock (asking) while (!over && !(steady ? flow.Open(clock.ElapsedMilliseconds) : asked)) Monitor.Wait(asking);
				if (over) break;
				bool alone;
				lock (asking) alone = steady && flow.Unsure(clock.ElapsedMilliseconds);
				if (alone) {
					leaving.Wait();
					lock (asking) alone = flow.Alone(clock.ElapsedMilliseconds);
					if (alone) {
						MemoryStream only = new MemoryStream();
						Ask(only);
						Send(only);
						continue;
					}
				}
				long began = clock.ElapsedMilliseconds + 1;
				if (began - looked > 1000) { screens = Pc.Screens(); looked = began; }
				Rectangle at = At();
				if (now == null || now.W != at.Width || now.H != at.Height) {
					bool first = now == null;
					if (now != null) { now.Dispose(); last.Dispose(); }
					NoFilm();
					now = new Canvas(at.Width, at.Height);
					last = new Canvas(at.Width, at.Height);
					rough = new long[(at.Height + Tile - 1) / Tile, (at.Width + Tile - 1) / Tile];
					since = new long[rough.GetLength(0), rough.GetLength(1)];
					moved = new long[rough.GetLength(0), rough.GetLength(1)];
					times = new int[rough.GetLength(0), rough.GetLength(1)];
					whole = true;
					if (!first && resizes) {
						// the new size first: what the picture is asked for in comes after it
						MemoryStream z = new MemoryStream();
						Program.Put32(z, 1);
						Program.Put32(z, 0);
						Program.Put16(z, at.Width);
						Program.Put16(z, at.Height);
						Program.Put32(z, -223);
						asked = false;
						Send(z);
						continue;
					}
				}
				Pc.Grab(now, at);
				bool all = whole;
				whole = false;
				if (broke) {
					// without it, then: all of it comes as it is
					NoFilm();
					broke = false;
					failed++;
					all = true;
				}
				if (all) NoFilm();
				int rows = rough.GetLength(0), cols = rough.GetLength(1), count = 0, again = 0;
				// (over a slow line there is a while between two looks at the screen)
				long gap = Math.Max(200, (began - before) * 3 / 2);
				before = began;
				bool[,] send = new bool[rows, cols], sharpen = new bool[rows, cols];
				for (int y = 0; y < rows; y++) for (int x = 0; x < cols; x++) {
					bool changed = Differs(now, last, x * Tile, y * Tile);
					send[y, x] = all || changed;
					if (!changed || all) continue;
					if (began - moved[y, x] > gap) { since[y, x] = began; times[y, x] = 0; }
					moved[y, x] = began;
					times[y, x]++;
				}
				bool fresh = false, plays = false;
				if (films && steady && failed < 3) {
					Rectangle part = Moving(since, moved, times, began, gap, at.Width, at.Height), next = Rectangle.Empty;
					if (!part.IsEmpty) {
						alive = began;
						if (film == null) next = part;
						else if (!film.At.Contains(part)) { if (began - made > 1000) next = Rectangle.Union(film.At, part); }
						else if ((long)part.Width * part.Height * 2 > (long)film.At.Width * film.At.Height) fits = began;
						else if (began - fits > 2000) next = part;
					}
					if (film != null && (began - alive > Math.Max(700, 3 * gap) || !next.IsEmpty)) {
						Rectangle was = film.At;
						NoFilm();
						for (int y = was.Y / Tile; y * Tile < was.Bottom; y++) for (int x = was.X / Tile; x * Tile < was.Right; x++) rough[y, x] = next.IsEmpty ? 1 : began;
					}
					if (!next.IsEmpty) try { film = new Film(next, small ? 4000000 : 9000000); fresh = true; made = fits = began; } catch (Exception e) { Trace.WriteLine(e); failed++; }
				}
				if (film != null) for (int y = film.At.Y / Tile; y * Tile < film.At.Bottom; y++) for (int x = film.At.X / Tile; x * Tile < film.At.Right; x++) {
					if (send[y, x]) plays = true;
					send[y, x] = false;
					rough[y, x] = 0;
				}
				foreach (bool one in send) if (one) count++;
				int quality = count <= 12 ? 0 : count > rough.Length / 3 ? 60 : 78;	// 0: every point as it is
				// (what makes the rest sharp again must not hold up a film, or fill a slow line)
				int most = film == null ? flow.Late > 60 ? 12 : 90 : flow.Late > 40 ? 0 : 6;
				for (int y = 0; y < rows; y++) for (int x = 0; x < cols; x++) {
					if (send[y, x]) rough[y, x] = quality > 0 ? began : 0;
					else if (rough[y, x] > 0 && began - rough[y, x] > 300 && again < most) { sharpen[y, x] = true; rough[y, x] = 0; again++; }
				}
				Film goes = plays || fresh ? film : null;
				if (goes != null) goes.Load(now);
				if (count + again == 0 && goes == null) { Rest(began, film == null ? 45 : Pace(began)); continue; }
				MemoryStream m = new MemoryStream();
				List<Rectangle> parts = Merge(send, at.Width, at.Height), sharp = Merge(sharpen, at.Width, at.Height);
				Program.Put16(m, 0);
				Program.Put16(m, parts.Count + sharp.Count + (goes == null ? 0 : 1));
				foreach (Rectangle r in parts) Part(m, now, r, quality);
				foreach (Rectangle r in sharp) Part(m, now, r, 0);
				asked = false;
				leaving.Wait();
				if (goes == null) Leave(m, null, false);
				else {
					goes.Turn();
					leaving = Task.Run(delegate { try { Leave(m, goes, fresh); } catch (Exception e) { Trace.WriteLine(e); } });
				}
				Canvas swap = last;
				last = now;
				now = swap;
				// (taking the picture already waits for the screen: a film is followed in step with it)
				Rest(began, film != null ? Pace(began) : films && steady ? 33 : 50);
			}
		} catch (Exception e) { Trace.WriteLine(e); }
		NoFilm();
		if (now != null) { now.Dispose(); last.Dispose(); }
		End();
	}
	int Pace(long now) { lock (asking) return flow.Pace(now, small, film.Spare); }
	void NoFilm() {
		leaving.Wait();
		if (film != null) film.Dispose();
		film = null;
	}
	/* M, and the film's next picture after it, on their way */
	void Leave(MemoryStream m, Film f, bool fresh) {
		if (f != null) {
			byte[] piece = null;
			try { f.Fit(flow, clock.ElapsedMilliseconds); piece = f.Next(); } catch (Exception e) { Trace.WriteLine(e); }
			if (piece == null) { broke = true; piece = new byte[0]; }
			Where(m, f.At, 50);
			Program.Put32(m, piece.Length);
			Program.Put32(m, fresh ? 2 : 0);	// 2: a film of its own, not the one before
			m.Write(piece, 0, piece.Length);
		}
		if (steady) Ask(m);
		Send(m);
	}
	/* It answers this once it has taken what came before */
	void Ask(MemoryStream m) {
		Program.Put32(m, 248 << 24);
		Program.Put32(m, unchecked((int)0x80000001));
		m.WriteByte(4);
		lock (asking) Program.Put32(m, flow.Sent(clock.ElapsedMilliseconds));
	}
	void Rest(long began, int ms) {
		long left = began + ms - clock.ElapsedMilliseconds;
		if (left > 0) Thread.Sleep((int)left);
	}

	/* The part of the screen where the most keeps changing: tiles that have for a while, and lie together */
	static Rectangle Moving(long[,] since, long[,] moved, int[,] times, long now, long gap, int w, int h) {
		int rows = since.GetLength(0), cols = since.GetLength(1), most = 11;
		bool[,] hot = new bool[rows, cols];
		for (int y = 0; y < rows; y++) for (int x = 0; x < cols; x++) hot[y, x] = times[y, x] > 3 && now - moved[y, x] < gap && now - since[y, x] > 250;
		Rectangle best = Rectangle.Empty;
		Queue<Point> next = new Queue<Point>();
		for (int y = 0; y < rows; y++) for (int x = 0; x < cols; x++) {
			if (!hot[y, x]) continue;
			int n = 0, x1 = x, x2 = x, y1 = y, y2 = y;
			hot[y, x] = false;
			next.Enqueue(new Point(x, y));
			while (next.Count > 0) {
				Point p = next.Dequeue();
				n++;
				x1 = Math.Min(x1, p.X); x2 = Math.Max(x2, p.X); y1 = Math.Min(y1, p.Y); y2 = Math.Max(y2, p.Y);
				for (int j = Math.Max(0, p.Y - 2); j < Math.Min(rows, p.Y + 3); j++) for (int i = Math.Max(0, p.X - 2); i < Math.Min(cols, p.X + 3); i++)
					if (hot[j, i]) { hot[j, i] = false; next.Enqueue(new Point(i, j)); }
			}
			if (n <= most) continue;
			most = n;
			int right = Math.Min(w, (x2 + 1) * Tile), low = Math.Min(h, (y2 + 1) * Tile);
			// (a film has an even number of points: a last tile that has not stays as it is)
			best = Rectangle.FromLTRB(x1 * Tile, y1 * Tile, right % 2 == 0 ? right : right / Tile * Tile, low % 2 == 0 ? low : low / Tile * Tile);
		}
		// (what the encoder takes)
		return best.Width < 64 || best.Height < 64 || best.Width > 4096 || best.Height > 2304 ? Rectangle.Empty : best;
	}

	static bool Differs(Canvas a, Canvas b, int x, int y) {
		int wide = Math.Min(Tile, a.W - x) * 4, end = Math.Min(y + Tile, a.H);
		for (; y < end; y++) {
			int at = (y * a.W + x) * 4;
			if (Pc.memcmp(a.Bits + at, b.Bits + at, (IntPtr)wide) != 0) return true;
		}
		return false;
	}
	/* tiles side by side, and the same ones below them, go as one piece */
	static List<Rectangle> Merge(bool[,] on, int w, int h) {
		List<Rectangle> all = new List<Rectangle>();
		int rows = on.GetLength(0), cols = on.GetLength(1);
		for (int y = 0; y < rows; y++) for (int x = 0; x < cols; x++) {
			if (!on[y, x]) continue;
			int x2 = x, y2 = y + 1;
			while (x2 < cols && on[y, x2]) x2++;
			for (bool same = true; y2 < rows; y2++) {
				for (int i = x; i < x2 && same; i++) same = on[y2, i];
				if (!same) break;
			}
			for (int j = y; j < y2; j++) for (int i = x; i < x2; i++) on[j, i] = false;
			all.Add(Rectangle.FromLTRB(x * Tile, y * Tile, Math.Min(w, x2 * Tile), Math.Min(h, y2 * Tile)));
		}
		return all;
	}
	static void Where(MemoryStream m, Rectangle r, int how) {
		Program.Put16(m, r.X);
		Program.Put16(m, r.Y);
		Program.Put16(m, r.Width);
		Program.Put16(m, r.Height);
		Program.Put32(m, how);
	}
	/* one piece, in VNC's "Tight" way: a PNG, or a JPEG where that would be far smaller */
	void Part(MemoryStream m, Canvas c, Rectangle r, int quality) {
		MemoryStream p = new MemoryStream();
		bool png = quality == 0;
		using (Bitmap b = c.Part(r)) {
			if (png) {
				b.Save(p, ImageFormat.Png);
				if (p.Length > 30000 && p.Length > (long)r.Width * r.Height) { png = false; quality = 92; p = new MemoryStream(); }
			}
			if (!png) using (EncoderParameters how = new EncoderParameters(1)) {
				how.Param[0] = new EncoderParameter(System.Drawing.Imaging.Encoder.Quality, (long)quality);
				b.Save(p, jpeg, how);
			}
		}
		Where(m, r, png ? -260 : 7);
		m.WriteByte((byte)(png ? 0xA0 : 0x90));
		int n = (int)p.Length;
		if (n >= 1 << 22) throw new InvalidDataException();
		m.WriteByte((byte)(n & 127 | (n > 127 ? 128 : 0)));
		if (n > 127) m.WriteByte((byte)(n >> 7 & 127 | (n > 16383 ? 128 : 0)));
		if (n > 16383) m.WriteByte((byte)(n >> 14));
		p.WriteTo(m);
	}
}

/* What is on its way to the browser. It answers after each picture, so when that takes longer than it
   has to, the way is full, and the next picture waits. */
class Flow {
	readonly Queue<long> sent = new Queue<long>();
	int last;		// the number of the latest one
	long least = 100;	// how long an answer takes when nothing else is on its way
	long since, latest;	// from when on it has taken longer without a break (0: it does not), and when the latest one went
	bool any;
	int probe;		// the number of the one that was sent alone, to see how long that takes now
	public volatile int Late;	// how much longer than the least
	double mean;	// ... lately
	int step;
	long stepped, patience = 4000;
	bool eased;

	public int Sent(long now) {
		if (now - latest > 1000) since = 0;	// (nothing went on: that says nothing about the way)
		latest = now;
		sent.Enqueue(now);
		return ++last;
	}
	public void Back(int number, long now) {
		// (it can only be about what is still out)
		int left = last - number;
		if (left < 0 || left >= sent.Count) return;
		long went = 0;
		while (sent.Count > left) went = sent.Dequeue();
		long took = now - went;
		if (!any || number == probe) { any = true; probe = 0; least = took; }
		least = Math.Min(least, took);
		if (took - least < 20) since = 0;
		else if (since == 0) since = now;
		Late = (int)(took - least);
		mean += (Late - mean) / 6;
	}
	/* It has taken longer for a while: because the way is full, or because it has become a longer one? That
	   shows once everything is back and one goes alone. (Never guessed: a browser that can't keep up would
	   be given ever more to be behind with) */
	public bool Unsure(long now) { return since > 0 && now - since > 8000; }
	public bool Alone(long now) {
		if (!Unsure(now) || sent.Count > 0) return false;
		probe = last + 1;
		return true;
	}
	public bool Open(long now) { return sent.Count == 0 || probe == 0 && !Unsure(now) && sent.Count < 16 && now - sent.Peek() < least + 110; }

	static readonly int[] Paces = { 15, 31, 48, 65, 98 };	// (just under a number of the screen's own pictures)
	/* How long from one picture of a film to the next: a browser that can't take them all gets fewer, evenly.
	   SPARE: fewer bits can still be tried first */
	public int Pace(long now, bool small, bool spare) {
		int low = small ? 1 : 0;
		if (step < low) step = low;
		if (mean > 60 && !spare && step < Paces.Length - 1 && now - stepped > 1200) {
			// (what was too much a moment ago is not tried again soon)
			patience = eased && now - stepped < 6000 ? Math.Min(60000, patience * 2) : patience;
			step++;
			stepped = now;
			eased = false;
		} else if (mean < 25 && step > low && now - stepped > patience) {
			step--;
			stepped = now;
			eased = true;
		}
		return Paces[step];
	}
}

/* The part of the screen in which a film runs, as H.264, with the encoder that comes with Windows. Not
   every Windows has it (the N editions); then no Film can be made and the screen goes in tiles only. */
class Film : IDisposable {
	public readonly Rectangle At;
	readonly IMFTransform mft;
	byte[] yuv, next;	// the picture that is made now, and the one after it
	readonly int[][] lines;
	const int Fps = 30, Step = 10000000 / Fps;	// (what the bits are shared out by: more or fewer may come)
	const string Rate = "f7222374-2144-4815-b550-a37f8e12ee52";
	readonly int most;
	int rate;	// bits in a second
	long n, tried;
	bool open;

	/* AT: even numbers only */
	public Film(Rectangle at, int top) {
		At = at;
		most = Math.Min(top, Math.Max(1500000, at.Width * at.Height * 9 / 2));
		rate = most * 2 / 3;
		yuv = new byte[at.Width * at.Height * 3 / 2];
		next = new byte[yuv.Length];
		lines = new int[at.Height][];
		Check(MFStartup(0x20070, 1));
		open = true;
		try {
			mft = (IMFTransform)Activator.CreateInstance(Type.GetTypeFromCLSID(new Guid("6ca50344-051a-4ded-9779-a43305165e35"), true));
			IMFAttributes to = Kind("34363248-0000-0010-8000-00AA00389B71"), from = Kind("3231564E-0000-0010-8000-00AA00389B71");
			Set(to, "20332624-fb0d-4d9e-bd0d-cbf6786c102e", rate);
			Set(to, "ad76a80b-2d5c-4e0b-b375-64e520137036", 77);	// Main
			Api("1c0608e9-370c-4710-8a58-cb6181c42423", (uint)0);	// a steady number of bits
			Api(Rate, (uint)rate);
			Api("9c27891a-ed7a-40e1-88e8-b22727a024ee", true);	// each picture comes out as soon as it is in
			Api("8d390aac-dc5c-4200-b57f-814d04babab2", (uint)0);
			Api("95f31b26-95a4-41aa-9303-246a7fc6eef1", (uint)100000);	// one whole picture, then only what changes
			Api("98332df8-03cd-476b-89fa-3f9e442dec9f", (uint)33);
			// one slice a picture: noVNC takes each for a picture of its own
			Api("e9e782ef-5f18-44c9-a90b-e9c3c2c17b0b", (uint)2);
			Api("92f51df3-07a5-4172-aefe-c69ca3b60e35", (uint)((at.Height + 15) / 16));
			mft.SetOutputType(0, to, 0);
			mft.SetInputType(0, from, 0);
			Marshal.ReleaseComObject(to);
			Marshal.ReleaseComObject(from);
			mft.ProcessMessage(0x10000000, IntPtr.Zero);	// begin
			mft.ProcessMessage(0x10000003, IntPtr.Zero);
		} catch (Exception) { Dispose(); throw; }
	}
	IMFAttributes Kind(string sub) {
		IMFAttributes a;
		Check(MFCreateMediaType(out a));
		Id(a, "48eba18e-f8c9-4687-bf11-0a74c9f96a8f", "73646976-0000-0010-8000-00AA00389B71");	// video
		Id(a, "f7e34c9a-42e8-4714-b74b-cb29d72c35e5", sub);
		Set(a, "e2724bb8-e676-4806-b4b2-a8d6efb44ccd", 2);	// whole pictures
		Two(a, "1652c33d-d6b2-4012-b834-72030849a37d", At.Width, At.Height);
		Two(a, "c459a2e8-3d2c-4e44-b132-fee5156c7bb0", Fps, 1);
		Two(a, "c6376a1e-8d0a-4027-be45-6d9a0ad39bb6", 1, 1);
		Set(a, "3e23d450-2c75-4d25-a00e-b91670d12327", 1);	// colors as in BT.709, 16 to 235
		Set(a, "c21b8ee5-b956-4071-8daf-325edf5cab11", 2);
		Set(a, "dbfbe4d7-0740-4ee0-8192-850ab0e21935", 2);
		Set(a, "5fb0fce9-be5c-4935-a811-ec838f8eed93", 5);
		return a;
	}
	static void Id(IMFAttributes a, string key, string v) { Guid k = new Guid(key), g = new Guid(v); a.SetGUID(ref k, ref g); }
	static void Set(IMFAttributes a, string key, int v) { Guid k = new Guid(key); a.SetUINT32(ref k, (uint)v); }
	static void Two(IMFAttributes a, string key, int x, int y) { Guid k = new Guid(key); a.SetUINT64(ref k, (ulong)(uint)x << 32 | (uint)y); }
	int Api(string key, object v) { Guid k = new Guid(key); return ((ICodecAPI)mft).SetValue(ref k, ref v); }
	static void Check(int hr) { if (hr < 0) Marshal.ThrowExceptionForHR(hr); }

	public bool Spare { get { return rate > most / 3; } }
	/* As many bits as the way to the browser takes */
	public void Fit(Flow flow, long now) {
		int to = rate;
		if (now - tried < 400) return;
		if (flow.Late > 90) to = Math.Max(400000, rate * 7 / 10);
		else if (flow.Late < 40 && now - tried > 1500) to = Math.Min(most, rate * 6 / 5);
		else return;
		tried = now;
		if (to != rate && Api(Rate, (uint)to) >= 0) rate = to;
	}

	/* The picture that was loaded is the one to make now. (Not while one is being made) */
	public void Turn() { byte[] b = yuv; yuv = next; next = b; }
	/* What the browser is sent for it, or null */
	public byte[] Next() {
		IMFSample s = Hold(yuv.Length);
		IMFMediaBuffer b;
		s.GetBufferByIndex(0, out b);
		IntPtr p;
		int max, now;
		b.Lock(out p, out max, out now);
		Marshal.Copy(yuv, 0, p, yuv.Length);
		b.Unlock();
		b.SetCurrentLength(yuv.Length);
		s.SetSampleTime(n++ * Step);
		s.SetSampleDuration(Step);
		mft.ProcessInput(0, s, 0);
		Marshal.ReleaseComObject(b);
		Marshal.ReleaseComObject(s);
		MemoryStream all = new MemoryStream();
		while (Take(all)) { }
		return all.Length == 0 ? null : all.ToArray();	// (one that starts a film can be read alone)
	}
	bool Take(MemoryStream to) {
		OutputInfo i;
		mft.GetOutputStreamInfo(0, out i);
		OutputBuffer o = new OutputBuffer();
		o.Sample = (i.Flags & 0x100) != 0 ? null : Hold(Math.Max(i.Size, yuv.Length));
		int how, hr = mft.ProcessOutput(0, 1, ref o, out how);
		try {
			if (hr == unchecked((int)0xC00D6D72)) return false;	// it wants the next picture first
			Check(hr);
			IMFMediaBuffer b;
			o.Sample.ConvertToContiguousBuffer(out b);
			IntPtr p;
			int max, size;
			b.Lock(out p, out max, out size);
			byte[] got = new byte[size];
			Marshal.Copy(p, got, 0, size);
			b.Unlock();
			Marshal.ReleaseComObject(b);
			to.Write(got, 0, size);
			return true;
		} finally { if (o.Sample != null) Marshal.ReleaseComObject(o.Sample); if (o.Events != IntPtr.Zero) Marshal.Release(o.Events); }
	}
	static IMFSample Hold(int size) {
		IMFSample s;
		IMFMediaBuffer b;
		Check(MFCreateSample(out s));
		Check(MFCreateMemoryBuffer(size, out b));
		s.AddBuffer(b);
		Marshal.ReleaseComObject(b);
		return s;
	}

	/* red, green and blue to brightness, and color for each four points */
	public void Load(Canvas c) {
		IntPtr bits = c.Bits;
		byte[] yuv = next;
		int wide = c.W, w = At.Width, h = At.Height, x0 = At.X, y0 = At.Y;
		Parallel.For(0, h / 2, delegate(int j) {
			int[] a = lines[2 * j] ?? (lines[2 * j] = new int[w]), b = lines[2 * j + 1] ?? (lines[2 * j + 1] = new int[w]);
			Marshal.Copy(bits + ((y0 + 2 * j) * wide + x0) * 4, a, 0, w);
			Marshal.Copy(bits + ((y0 + 2 * j + 1) * wide + x0) * 4, b, 0, w);
			int ya = 2 * j * w, yb = ya + w, color = w * h + j * w;
			for (int x = 0; x < w; x += 2) {
				int p = a[x], q = a[x + 1], r = b[x], s = b[x + 1];
				yuv[ya + x] = Light(p);
				yuv[ya + x + 1] = Light(q);
				yuv[yb + x] = Light(r);
				yuv[yb + x + 1] = Light(s);
				int red = (p >> 16 & 255) + (q >> 16 & 255) + (r >> 16 & 255) + (s >> 16 & 255), green = (p >> 8 & 255) + (q >> 8 & 255) + (r >> 8 & 255) + (s >> 8 & 255), blue = (p & 255) + (q & 255) + (r & 255) + (s & 255);
				yuv[color + x] = (byte)((-6596 * red - 22189 * green + 28784 * blue + (128 << 18) + (1 << 17)) >> 18);
				yuv[color + x + 1] = (byte)((28784 * red - 26145 * green - 2639 * blue + (128 << 18) + (1 << 17)) >> 18);
			}
		});
	}
	static byte Light(int p) { return (byte)((11966 * (p >> 16 & 255) + 40254 * (p >> 8 & 255) + 4064 * (p & 255) + (16 << 16) + (1 << 15)) >> 16); }

	public void Dispose() {
		if (mft != null) Marshal.ReleaseComObject(mft);
		if (open) MFShutdown();
		open = false;
	}

	[DllImport("mfplat.dll")] static extern int MFStartup(int version, int how);
	[DllImport("mfplat.dll")] static extern int MFShutdown();
	[DllImport("mfplat.dll")] static extern int MFCreateMediaType(out IMFAttributes t);
	[DllImport("mfplat.dll")] static extern int MFCreateSample(out IMFSample s);
	[DllImport("mfplat.dll")] static extern int MFCreateMemoryBuffer(int size, out IMFMediaBuffer b);
}
[StructLayout(LayoutKind.Sequential)] struct OutputInfo { public int Flags, Size, Align; }
[StructLayout(LayoutKind.Sequential)] struct OutputBuffer { public int Stream; public IMFSample Sample; public int Status; public IntPtr Events; }
// (what is not used here keeps its place in the order, without a name of its own)
[ComImport, Guid("2cd2d921-c447-44a7-a13c-4adabfc247e3"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IMFAttributes {
	void a1(); void a2(); void a3(); void a4(); void a5(); void a6(); void a7(); void a8(); void a9(); void a10(); void a11(); void a12(); void a13(); void a14(); void a15(); void a16(); void a17(); void a18();
	void SetUINT32(ref Guid key, uint v);
	void SetUINT64(ref Guid key, ulong v);
	void SetDouble(ref Guid key, double v);
	void SetGUID(ref Guid key, ref Guid v);
}
[ComImport, Guid("c40a00f2-b93a-4d80-ae8c-5a1c634f58e4"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IMFSample {
	void a1(); void a2(); void a3(); void a4(); void a5(); void a6(); void a7(); void a8(); void a9(); void a10(); void a11(); void a12(); void a13(); void a14(); void a15(); void a16(); void a17(); void a18();
	void a19(); void a20(); void a21(); void a22(); void a23(); void a24(); void a25(); void a26(); void a27(); void a28(); void a29(); void a30();
	void GetSampleFlags(out int f); void SetSampleFlags(int f); void GetSampleTime(out long t); void SetSampleTime(long t); void GetSampleDuration(out long t); void SetSampleDuration(long t); void GetBufferCount(out int n);
	void GetBufferByIndex(int i, out IMFMediaBuffer b);
	void ConvertToContiguousBuffer(out IMFMediaBuffer b);
	void AddBuffer(IMFMediaBuffer b);
}
[ComImport, Guid("045FA593-8799-42b8-BC8D-8968C6453507"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IMFMediaBuffer {
	void Lock(out IntPtr p, out int max, out int now);
	void Unlock();
	void GetCurrentLength(out int n);
	void SetCurrentLength(int n);
}
[ComImport, Guid("bf94c121-5b05-4e6f-8000-ba598961414d"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IMFTransform {
	void a1(); void a2(); void a3(); void a4();
	void GetOutputStreamInfo(int stream, out OutputInfo i);
	void a6(); void a7(); void a8(); void a9(); void a10(); void a11(); void a12();
	void SetInputType(int stream, IMFAttributes t, int how);
	void SetOutputType(int stream, IMFAttributes t, int how);
	void a15(); void a16(); void a17(); void a18(); void a19(); void a20();
	void ProcessMessage(int what, IntPtr p);
	void ProcessInput(int stream, IMFSample s, int how);
	[PreserveSig] int ProcessOutput(int how, int n, ref OutputBuffer o, out int status);
}
[ComImport, Guid("901db4c7-31ce-41a2-85dc-8fa0bf41b8da"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface ICodecAPI {
	void a1(); void a2(); void a3(); void a4(); void a5(); void a6();
	[PreserveSig] int SetValue(ref Guid key, [In, MarshalAs(UnmanagedType.Struct)] ref object v);
}

/* The mouse and the keys that come from the browser. */
class Hands {
	readonly HashSet<uint> down = new HashSet<uint>();
	readonly Dictionary<uint, ushort> sent = new Dictionary<uint, ushort>();	// the key a sign went out as
	int buttons;
	// key: Windows' number for it; with Ext: one of the keys that were added to the first keyboards
	const ushort Ext = 0x100;
	static readonly Dictionary<uint, ushort> Named = new Dictionary<uint, ushort> {
		{ 0xff08, 0x08 }, { 0xff09, 0x09 }, { 0xff0d, 0x0d }, { 0xff1b, 0x1b }, { 0xff13, 0x13 }, { 0xff14, 0x91 }, { 0xff7f, 0x90 | Ext }, { 0xff61, 0x2c | Ext },
		{ 0xffff, 0x2e | Ext }, { 0xff50, 0x24 | Ext }, { 0xff51, 0x25 | Ext }, { 0xff52, 0x26 | Ext }, { 0xff53, 0x27 | Ext }, { 0xff54, 0x28 | Ext },
		{ 0xff55, 0x21 | Ext }, { 0xff56, 0x22 | Ext }, { 0xff57, 0x23 | Ext }, { 0xff63, 0x2d | Ext }, { 0xff67, 0x5d | Ext }, { 0xff8d, 0x0d | Ext },
		{ 0xff95, 0x24 | Ext }, { 0xff96, 0x25 | Ext }, { 0xff97, 0x26 | Ext }, { 0xff98, 0x27 | Ext }, { 0xff99, 0x28 | Ext }, { 0xff9a, 0x21 | Ext },
		{ 0xff9b, 0x22 | Ext }, { 0xff9c, 0x23 | Ext }, { 0xff9e, 0x2d | Ext }, { 0xff9f, 0x2e | Ext },
		{ 0xffe1, 0xa0 }, { 0xffe2, 0xa1 | Ext }, { 0xffe3, 0xa2 }, { 0xffe4, 0xa3 | Ext }, { 0xffe9, 0xa4 }, { 0xffea, 0xa5 | Ext },
		{ 0xffe7, 0x5b | Ext }, { 0xffe8, 0x5c | Ext }, { 0xffeb, 0x5b | Ext }, { 0xffec, 0x5c | Ext } };
	static readonly uint[] Shift = { 0xffe1, 0xffe2 }, Others = { 0xffe3, 0xffe4, 0xffe9, 0xffea, 0xffe7, 0xffe8, 0xffeb, 0xffec };

	bool Held(uint[] any) { foreach (uint k in any) if (down.Contains(k)) return true; return false; }

	/* SYM: VNC's number for a key or a sign */
	public void Key(uint sym, bool press) {
		lock (down) {
			ushort vk;
			if (sym >= 0xffbe && sym <= 0xffd5) vk = (ushort)(0x70 + sym - 0xffbe);	// F1 to F24
			else if (!Named.TryGetValue(sym, out vk)) {
				Sign(sym >= 0xffaa && sym <= 0xffbd ? sym - 0xff80 : sym, press);	// (0xffaa and up: the number pad's signs)
				return;
			}
			if (press) down.Add(sym); else if (!down.Remove(sym)) return;
			Pc.Key((ushort)(vk & 0xff), (vk & Ext) != 0, press);
		}
	}
	void Sign(uint sym, bool press) {
		uint c = sym >= 0x20 && sym <= 0xff ? sym : sym >= 0x01000100 && sym <= 0x0110ffff ? sym - 0x01000000 : 0;
		if (c == 0 || c >= 0xd800 && c < 0xe000) return;	// (Caps Lock and AltGr too: signs come as they were typed)
		ushort vk;
		if (!press) {
			if (!sent.TryGetValue(sym, out vk)) return;
			sent.Remove(sym);
			if (vk != 0) Pc.Key(vk, false, false); else Pc.Sign(c, false);
			return;
		}
		// as the key it is on this keyboard, so that shortcuts work, where that key now gives this very sign
		vk = Pc.KeyOf(c, Held(Shift), Held(Others));
		if (sent.ContainsKey(sym) && sent[sym] != vk) Sign(sym, false);
		sent[sym] = vk;
		if (vk != 0) Pc.Key(vk, false, true); else Pc.Sign(c, true);
	}
	/* MASK: the buttons that are down now; the wheel's four ways are buttons that go down for a moment */
	public void Mouse(int mask, int x, int y) {
		lock (down) {
			Pc.Mouse(0x1 | 0x8000 | 0x4000, x, y, 0);
			int[,] all = { { 1, 0x2, 0x4 }, { 2, 0x20, 0x40 }, { 4, 0x8, 0x10 } };
			for (int i = 0; i < 3; i++) if (((mask ^ buttons) & all[i, 0]) != 0) Pc.Mouse(all[i, (mask & all[i, 0]) != 0 ? 1 : 2], x, y, 0);
			int turned = mask & ~buttons;
			if ((turned & 8) != 0) Pc.Mouse(0x800, x, y, 120);
			if ((turned & 16) != 0) Pc.Mouse(0x800, x, y, -120);
			if ((turned & 32) != 0) Pc.Mouse(0x1000, x, y, -120);
			if ((turned & 64) != 0) Pc.Mouse(0x1000, x, y, 120);
			buttons = mask;
		}
	}
	/* nothing stays pressed when the session ends */
	public void LetGo() {
		lock (down) {
			foreach (uint k in new List<uint>(down)) Key(k, false);
			foreach (uint k in new List<uint>(sent.Keys)) Sign(k, false);
			if ((buttons & 1) != 0) Pc.Mouse(0x4, 0, 0, 0);
			if ((buttons & 2) != 0) Pc.Mouse(0x40, 0, 0, 0);
			if ((buttons & 4) != 0) Pc.Mouse(0x10, 0, 0, 0);
			buttons = 0;
		}
	}
}

/* ------------------------------------------------------------------ Windows itself */

static class Pc {
	// ==== what this PC is asked and told
	/* the session to share: the one at the PC's own screen, else another that is in use */
	public static Session Find() {
		IntPtr list;
		int count, own = WTSGetActiveConsoleSessionId();
		Session found = null;
		if (!WTSEnumerateSessions(IntPtr.Zero, 0, 1, out list, out count)) return null;
		try {
			int size = Marshal.SizeOf(typeof(SessionInfo));
			for (int i = 0; i < count; i++) {
				SessionInfo s = (SessionInfo)Marshal.PtrToStructure(list + i * size, typeof(SessionInfo));
				if (s.State != 0) continue;	// 0: in use
				string user = Ask(s.Id, 5), domain = Ask(s.Id, 7);
				if (user == "" || found != null && s.Id != own) continue;
				try { found = new Session { Id = s.Id, User = (SecurityIdentifier)new NTAccount(domain, user).Translate(typeof(SecurityIdentifier)) }; }
				catch (IdentityNotMappedException) { }
			}
		} finally { WTSFreeMemory(list); }
		return found;
	}
	static string Ask(int id, int what) {
		IntPtr text;
		int n;
		if (!WTSQuerySessionInformation(IntPtr.Zero, id, what, out text, out n)) return "";
		try { return Marshal.PtrToStringUni(text) ?? ""; } finally { WTSFreeMemory(text); }
	}

	/* Windows checks the user name and password: "", or "login" (wrong) or "rights" (right, but not theirs to use) */
	public static string Check(string user, string password, Session s) {
		IntPtr token = IntPtr.Zero;
		int cut = user.IndexOf('\\');
		List<string[]> ways = new List<string[]>();
		if (cut > 0) ways.Add(new string[] { user.Substring(cut + 1), user.Substring(0, cut) });
		else if (user.IndexOf('@') > 0) { ways.Add(new string[] { user, null }); ways.Add(new string[] { user, "MicrosoftAccount" }); }
		else ways.Add(new string[] { user, "." });
		foreach (string[] w in ways) if (LogonUser(w[0], w[1], password, 3, 0, out token)) break;
		if (token == IntPtr.Zero) return "login";
		try {
			using (WindowsIdentity id = new WindowsIdentity(token)) {
				if (id.User == s.User) return "";
				foreach (Claim c in id.Claims)
					// administrators and "Remote Desktop Users", the ones Remote Desktop lets in as well
					if ((c.Type == ClaimTypes.GroupSid || c.Type == ClaimTypes.DenyOnlySid) && (c.Value == "S-1-5-32-544" || c.Value == "S-1-5-32-555")) return "";
			}
			return "rights";
		} finally { CloseHandle(token); }
	}

	/* Starts the sharer in that session, as the person who is signed in there */
	public static Process Launch(Session s) {
		IntPtr token, world = IntPtr.Zero;
		if (!WTSQueryUserToken(s.Id, out token)) return null;
		try {
			CreateEnvironmentBlock(out world, token, false);
			StartupInfo how = new StartupInfo();
			how.Size = Marshal.SizeOf(how);
			how.Desktop = "winsta0\\default";
			ProcessInfo made;
			string exe = Assembly.GetExecutingAssembly().Location;
			if (!CreateProcessAsUser(token, exe, new StringBuilder("\"" + exe + "\" --screen"), IntPtr.Zero, IntPtr.Zero, false, 0x400, world, Environment.SystemDirectory, ref how, out made)) return null;
			try { Process p = Process.GetProcessById(made.Id); IntPtr kept = p.Handle; return p; }
			catch (ArgumentException) { return null; }
			finally { CloseHandle(made.Process); CloseHandle(made.Thread); }
		} finally {
			if (world != IntPtr.Zero) DestroyEnvironmentBlock(world);
			CloseHandle(token);
		}
	}
	/* whether the pipe is the gate's: made by Windows' system account */
	public static bool Trusted(NamedPipeClientStream pipe) {
		string owner = pipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier)).Value;
		return owner == "S-1-5-18" || owner == "S-1-5-32-544";
	}

	/* every point of the screen as it is, also where Windows makes things larger */
	public static void Sharp() {
		try { if (SetProcessDpiAwarenessContext((IntPtr)(-4))) return; } catch (EntryPointNotFoundException) { }
		SetProcessDPIAware();
	}
	public static float Scale() { using (Graphics g = Graphics.FromHwnd(IntPtr.Zero)) return Math.Max(1, g.DpiX / 96); }
	public static void OnTop(Form f) { SetWindowPos(f.Handle, (IntPtr)(-1), 0, 0, 0, 0, 0x1 | 0x2 | 0x10); }

	/* the screens, the main one first */
	public static Rectangle[] Screens() {
		List<Rectangle> all = new List<Rectangle>();
		EnumDisplayMonitors(IntPtr.Zero, IntPtr.Zero, delegate(IntPtr m, IntPtr dc, ref Rect r, IntPtr p) { all.Add(Rectangle.FromLTRB(r.Left, r.Top, r.Right, r.Bottom)); return true; }, IntPtr.Zero);
		if (all.Count == 0) all.Add(new Rectangle(0, 0, 1024, 768));
		all.Sort(delegate(Rectangle a, Rectangle b) {
			bool ma = a.Location == Point.Empty, mb = b.Location == Point.Empty;
			return ma != mb ? (ma ? -1 : 1) : a.X != b.X ? a.X.CompareTo(b.X) : a.Y.CompareTo(b.Y);
		});
		return all.ToArray();
	}

	/* A picture of one screen, with the mouse pointer in it. Of what Windows protects there is none:
	   it says so instead, and false comes back */
	public static bool Grab(Canvas c, Rectangle at) {
		IntPtr shown = OpenInputDesktop(0, false, 0x1);
		bool open = shown != IntPtr.Zero;
		if (open) {
			CloseDesktop(shown);
			IntPtr screen = GetDC(IntPtr.Zero);
			open = BitBlt(c.Dc, 0, 0, c.W, c.H, screen, at.X, at.Y, 0xCC0020);
			ReleaseDC(IntPtr.Zero, screen);
		}
		if (!open) { Note(c); return false; }
		CursorInfo i = new CursorInfo();
		i.Size = Marshal.SizeOf(i);
		IconInfo spot;
		if (GetCursorInfo(ref i) && i.Flags == 1 && GetIconInfo(i.Cursor, out spot)) {
			DrawIconEx(c.Dc, i.X - at.X - spot.X, i.Y - at.Y - spot.Y, i.Cursor, 0, 0, 0, IntPtr.Zero, 0x3);
			if (spot.Mask != IntPtr.Zero) DeleteObject(spot.Mask);
			if (spot.Color != IntPtr.Zero) DeleteObject(spot.Color);
		}
		return true;
	}
	static void Note(Canvas c) {
		using (Graphics g = Graphics.FromHdc(c.Dc))
		using (Font f = new Font("Segoe UI", Math.Max(14, c.W / 48), GraphicsUnit.Pixel))
		using (StringFormat mid = new StringFormat()) {
			mid.Alignment = mid.LineAlignment = StringAlignment.Center;
			g.Clear(Color.FromArgb(20, 24, 31));
			g.DrawString("This PC is locked, or Windows is asking for an administrator.\nWindows does not let that be shared. The picture comes back afterwards.", f, Brushes.White, new RectangleF(c.W / 10, 0, c.W * 0.8f, c.H), mid);
		}
	}

	/* The key that now gives the sign C on this keyboard, or 0. With Ctrl, Alt or the Windows key held,
	   any key it is on: a shortcut */
	public static volatile bool Caps;	// Caps Lock is on (only a window's own thread is told)
	public static ushort KeyOf(uint c, bool shift, bool others) {
		if (c > 0xffff) return 0;
		int thread;
		IntPtr keys = GetKeyboardLayout(GetWindowThreadProcessId(GetForegroundWindow(), out thread));
		short k = VkKeyScanEx((char)c, keys);
		if (k == -1) return 0;
		int state = k >> 8 & 0xff;
		if (others) return (ushort)(k & 0xff);
		return state == (shift ? 1 : 0) && !Caps ? (ushort)(k & 0xff) : (ushort)0;
	}
	public static void Key(ushort vk, bool ext, bool press) {
		Put(vk, (ushort)MapVirtualKey(vk, 0), (ext ? 1u : 0) | (press ? 0u : 2));
	}
	public static void Sign(uint c, bool press) {
		foreach (char one in char.ConvertFromUtf32((int)c)) Put(0, one, 4 | (press ? 0u : 2));
	}
	static void Put(ushort vk, ushort scan, uint flags) {
		Input i = new Input();
		i.Type = 1;
		i.Is.Key.Vk = vk;
		i.Is.Key.Scan = scan;
		i.Is.Key.Flags = flags;
		SendInput(1, new Input[] { i }, Marshal.SizeOf(typeof(Input)));
	}
	/* a place on all screens together, in the 65536ths Windows wants it in: rounded so that it comes out as the same point */
	public static int Of65536(int at, int from, int size) { return (int)(((long)(at - from) * 65536 + size - 1) / size); }
	public static void Mouse(int flags, int x, int y, int turn) {
		if (GetSystemMetrics(23) != 0) {	// a left-handed mouse
			int left = flags & 0x6, right = flags & 0x18;
			flags = flags & ~0x1e | left << 2 | right >> 2;
		}
		Input i = new Input();
		i.Is.Mouse.Flags = (uint)flags;
		if ((flags & 1) != 0) {
			i.Is.Mouse.X = Of65536(x, GetSystemMetrics(76), GetSystemMetrics(78));
			i.Is.Mouse.Y = Of65536(y, GetSystemMetrics(77), GetSystemMetrics(79));
		}
		i.Is.Mouse.Data = turn;
		SendInput(1, new Input[] { i }, Marshal.SizeOf(typeof(Input)));
	}
	// ==== its functions

	[StructLayout(LayoutKind.Sequential)] public struct BitmapInfo { public int Size, Width, Height; public short Planes, BitCount; public int Compression, ImageSize, XPer, YPer, Used, Important, Colors; }
	[StructLayout(LayoutKind.Sequential)] struct SessionInfo { public int Id; public IntPtr Name; public int State; }
	[StructLayout(LayoutKind.Sequential)] struct Rect { public int Left, Top, Right, Bottom; }
	[StructLayout(LayoutKind.Sequential)] struct CursorInfo { public int Size, Flags; public IntPtr Cursor; public int X, Y; }
	[StructLayout(LayoutKind.Sequential)] struct IconInfo { public int Icon, X, Y; public IntPtr Mask, Color; }
	[StructLayout(LayoutKind.Sequential)] struct MouseInput { public int X, Y, Data; public uint Flags, Time; public IntPtr Extra; }
	[StructLayout(LayoutKind.Sequential)] struct KeyInput { public ushort Vk, Scan; public uint Flags, Time; public IntPtr Extra; }
	[StructLayout(LayoutKind.Explicit)] struct Either { [FieldOffset(0)] public MouseInput Mouse; [FieldOffset(0)] public KeyInput Key; }
	[StructLayout(LayoutKind.Sequential)] struct Input { public int Type; public Either Is; }
	[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct StartupInfo { public int Size; public string Reserved, Desktop, Title; public int X, Y, XSize, YSize, XChars, YChars, Fill, Flags; public short Show, More; public IntPtr More2, In, Out, Error; }
	[StructLayout(LayoutKind.Sequential)] struct ProcessInfo { public IntPtr Process, Thread; public int Id, ThreadId; }
	delegate bool EachMonitor(IntPtr monitor, IntPtr dc, ref Rect r, IntPtr p);

	[DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "WTSEnumerateSessionsW")] static extern bool WTSEnumerateSessions(IntPtr server, int zero, int version, out IntPtr list, out int count);
	[DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "WTSQuerySessionInformationW")] static extern bool WTSQuerySessionInformation(IntPtr server, int id, int what, out IntPtr text, out int size);
	[DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr p);
	[DllImport("wtsapi32.dll", SetLastError = true)] static extern bool WTSQueryUserToken(int id, out IntPtr token);
	[DllImport("kernel32.dll")] static extern int WTSGetActiveConsoleSessionId();
	[DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
	[DllImport("kernel32.dll", SetLastError = true)] public static extern bool GetNamedPipeClientProcessId(IntPtr pipe, out uint id);
	[DllImport("userenv.dll")] static extern bool CreateEnvironmentBlock(out IntPtr world, IntPtr token, bool inherit);
	[DllImport("userenv.dll")] static extern bool DestroyEnvironmentBlock(IntPtr world);
	[DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "LogonUserW")] static extern bool LogonUser(string user, string domain, string password, int kind, int provider, out IntPtr token);
	[DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "CreateProcessAsUserW")] static extern bool CreateProcessAsUser(IntPtr token, string exe, StringBuilder line, IntPtr a, IntPtr b, bool inherit, int flags, IntPtr world, string folder, ref StartupInfo how, out ProcessInfo made);
	[DllImport("gdi32.dll", SetLastError = true)] public static extern IntPtr CreateCompatibleDC(IntPtr dc);
	[DllImport("gdi32.dll", SetLastError = true)] public static extern IntPtr CreateDIBSection(IntPtr dc, ref BitmapInfo i, int usage, out IntPtr bits, IntPtr section, int offset);
	[DllImport("gdi32.dll")] public static extern IntPtr SelectObject(IntPtr dc, IntPtr o);
	[DllImport("gdi32.dll")] public static extern bool DeleteObject(IntPtr o);
	[DllImport("gdi32.dll")] public static extern bool DeleteDC(IntPtr dc);
	[DllImport("gdi32.dll", SetLastError = true)] static extern bool BitBlt(IntPtr to, int x, int y, int w, int h, IntPtr from, int fx, int fy, int how);
	[DllImport("msvcrt.dll", CallingConvention = CallingConvention.Cdecl)] public static extern int memcmp(IntPtr a, IntPtr b, IntPtr n);
	[DllImport("user32.dll")] static extern IntPtr GetDC(IntPtr w);
	[DllImport("user32.dll")] static extern int ReleaseDC(IntPtr w, IntPtr dc);
	[DllImport("user32.dll", SetLastError = true)] static extern IntPtr OpenInputDesktop(int flags, bool inherit, int access);
	[DllImport("user32.dll")] static extern bool CloseDesktop(IntPtr d);
	[DllImport("user32.dll")] static extern bool EnumDisplayMonitors(IntPtr dc, IntPtr clip, EachMonitor each, IntPtr p);
	[DllImport("user32.dll")] static extern bool GetCursorInfo(ref CursorInfo i);
	[DllImport("user32.dll")] static extern bool GetIconInfo(IntPtr icon, out IconInfo i);
	[DllImport("user32.dll")] static extern bool DrawIconEx(IntPtr dc, int x, int y, IntPtr icon, int w, int h, int step, IntPtr brush, int flags);
	[DllImport("user32.dll")] static extern bool SetProcessDpiAwarenessContext(IntPtr how);
	[DllImport("user32.dll")] static extern bool SetProcessDPIAware();
	[DllImport("user32.dll")] static extern bool SetWindowPos(IntPtr w, IntPtr after, int x, int y, int cx, int cy, int flags);
	[DllImport("user32.dll")] static extern int GetSystemMetrics(int what);
	[DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
	[DllImport("user32.dll")] static extern int GetWindowThreadProcessId(IntPtr w, out int process);
	[DllImport("user32.dll")] static extern IntPtr GetKeyboardLayout(int thread);
	[DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern short VkKeyScanEx(char c, IntPtr layout);
	[DllImport("user32.dll")] static extern int MapVirtualKey(int code, int how);
	[DllImport("user32.dll", SetLastError = true)] static extern uint SendInput(int n, Input[] all, int size);
}
}
