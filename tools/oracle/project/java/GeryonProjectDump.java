// Geryon project oracle: lists Ghidra projects with Ghidra's own classes, in the JSON
// lines format `geryon-cli project ls --dump` writes (tools/oracle/project/README.md).
//
// Two views per project: the raw local file systems under <name>.rep (idata, versioned,
// user) as LocalFileSystem reads them, and the project as DefaultProjectData presents it
// (folders, files, links), opened as a read-only view so no lock is taken.
//
// Usage: java -cp <classes>:<Ghidra jars> GeryonProjectDump --install <ghidra> --list <file>
// Each list line is "<project dir>\t<project name>\t<output>". One status line per project
// goes to stdout: "ok\t<project>" or "fail\t<project>\t<message>".

import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;

import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.framework.data.DefaultProjectData;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.model.LinkFileInfo;
import ghidra.framework.model.ProjectLocator;
import ghidra.framework.store.DataFileItem;
import ghidra.framework.store.DatabaseItem;
import ghidra.framework.store.FolderItem;
import ghidra.framework.store.TextDataItem;
import ghidra.framework.store.local.LocalFileSystem;

public class GeryonProjectDump {

	/** Code-point order, which is UTF-8 byte order, so both sides sort alike. */
	private static final Comparator<String> CODE_POINTS = (a, b) -> {
		int i = 0, j = 0;
		while (i < a.length() && j < b.length()) {
			int ca = a.codePointAt(i), cb = b.codePointAt(j);
			if (ca != cb) {
				return Integer.compare(ca, cb);
			}
			i += Character.charCount(ca);
			j += Character.charCount(cb);
		}
		return Integer.compare(a.length() - i, b.length() - j);
	};

	public static void main(String[] args) throws Exception {
		String install = null;
		String list = null;
		for (int i = 0; i + 1 < args.length; i += 2) {
			switch (args[i]) {
				case "--install" -> install = args[i + 1];
				case "--list" -> list = args[i + 1];
				default -> throw new IllegalArgumentException("unknown option " + args[i]);
			}
		}
		if (install == null || list == null) {
			throw new IllegalArgumentException("usage: --install <ghidra> --list <file>");
		}
		Application.initializeApplication(new GhidraApplicationLayout(new File(install)),
			new HeadlessGhidraApplicationConfiguration());
		for (String line : Files.readAllLines(new File(list).toPath(), StandardCharsets.UTF_8)) {
			if (line.isEmpty()) {
				continue;
			}
			String[] job = line.split("\t", 3);
			System.out.println(dumpOne(job[0], job[1], new File(job[2])));
		}
		System.out.flush();
		System.exit(0);
	}

	private static String dumpOne(String dir, String name, File out) {
		try (OutputStream os = new BufferedOutputStream(new FileOutputStream(out), 1 << 16)) {
			Line l = new Line(os);
			ProjectLocator locator = new ProjectLocator(dir, name);
			l.raw("{\"t\":\"project\",\"name\":").str(name).raw("}").end();
			for (String fsName : new String[] { "idata", "versioned", "user" }) {
				dumpFileSystem(l, fsName, new File(locator.getProjectDir(), fsName));
			}
			DefaultProjectData data = new DefaultProjectData(locator, false, false);
			try {
				dumpFolder(l, data.getRootFolder());
			}
			finally {
				data.close();
			}
			return "ok\t" + dir + "/" + name;
		}
		catch (Throwable t) {
			return "fail\t" + dir + "/" + name + "\t" + String.valueOf(t).replace('\n', ' ');
		}
	}

	// --- raw file systems ---------------------------------------------------------------

	private static void dumpFileSystem(Line l, String fsName, File root) throws IOException {
		if (!root.isDirectory()) {
			return;
		}
		LocalFileSystem fs;
		try {
			fs = LocalFileSystem.getLocalFileSystem(root.getPath(), false,
				fsName.equals("versioned"), true, false);
		}
		catch (IOException e) {
			l.raw("{\"t\":\"error\",\"fs\":").str(fsName).raw(",\"message\":").str(String.valueOf(e));
			l.raw("}").end();
			return;
		}
		try {
			l.raw("{\"t\":\"fs\",\"fs\":").str(fsName).raw(",\"kind\":").str(fs.getClass().getSimpleName());
			l.raw("}").end();
			dumpFsFolder(l, fs, fsName, "/");
		}
		finally {
			fs.dispose();
		}
	}

	private static void dumpFsFolder(Line l, LocalFileSystem fs, String fsName, String path)
			throws IOException {
		l.raw("{\"t\":\"fsfolder\",\"fs\":").str(fsName).raw(",\"path\":").str(path).raw("}").end();
		String[] items = fs.getItemNames(path);
		Arrays.sort(items, CODE_POINTS);
		for (String itemName : items) {
			FolderItem item = fs.getItem(path, itemName);
			if (item == null) {
				continue; // no usable storage: Ghidra drops the item
			}
			l.raw("{\"t\":\"item\",\"fs\":").str(fsName).raw(",\"path\":").str(item.getPathName());
			l.raw(",\"kind\":").str(kind(item)).raw(",\"file_id\":").str(item.getFileID());
			l.raw(",\"content_type\":").str(item.getContentType());
			l.raw(",\"content_type_version\":").num(item.getContentTypeVersion());
			l.raw(",\"read_only\":").bool(item.isReadOnly());
			l.raw(",\"version\":").num(item.getCurrentVersion());
			// A versioned file system's items have no checkout: Ghidra's getters throw there, and
			// the item holds DEFAULT_CHECKOUT_ID and no versions (the versioned fixture).
			boolean checkouts = !fs.isVersioned();
			l.raw(",\"checkout_id\":").num(checkouts ? item.getCheckoutId() : -1);
			l.raw(",\"checkout_version\":").num(checkouts ? item.getCheckoutVersion() : -1);
			l.raw(",\"local_checkout_version\":").num(checkouts ? item.getLocalCheckoutVersion() : -1);
			l.raw(",\"length\":").num(item.length());
			if (item instanceof TextDataItem text) {
				l.raw(",\"text\":").str(text.getTextData());
			}
			l.raw("}").end();
		}
		String[] folders = fs.getFolderNames(path);
		Arrays.sort(folders, CODE_POINTS);
		for (String folder : folders) {
			dumpFsFolder(l, fs, fsName, path.equals("/") ? "/" + folder : path + "/" + folder);
		}
	}

	private static String kind(FolderItem item) {
		if (item instanceof DatabaseItem) {
			return "database";
		}
		if (item instanceof DataFileItem) {
			return "datafile";
		}
		if (item instanceof TextDataItem) {
			return "link";
		}
		return "unknown";
	}

	// --- project view -------------------------------------------------------------------

	private static void dumpFolder(Line l, DomainFolder folder) throws IOException {
		l.raw("{\"t\":\"folder\",\"path\":").str(folder.getPathname()).raw("}").end();
		List<DomainFile> files = new ArrayList<>(List.of(folder.getFiles()));
		files.sort(Comparator.comparing(DomainFile::getName, CODE_POINTS));
		for (DomainFile f : files) {
			l.raw("{\"t\":\"file\",\"path\":").str(f.getPathname());
			l.raw(",\"content_type\":").str(f.getContentType()).raw(",\"file_id\":").str(f.getFileID());
			l.raw(",\"read_only\":").bool(f.isReadOnly()).raw(",\"versioned\":").bool(f.isVersioned());
			l.raw(",\"version\":").num(f.getVersion()).raw(",\"latest_version\":").num(f.getLatestVersion());
			l.raw(",\"checked_out\":").bool(f.isCheckedOut());
			l.raw(",\"length\":").num(f.length());
			if (f.isLink()) {
				LinkFileInfo link = f.getLinkInfo();
				l.raw(",\"link\":{\"path\":").str(link.getLinkPath());
				l.raw(",\"folder\":").bool(link.isFolderLink()).raw(",\"external\":").bool(link.isExternalLink());
				l.raw("}");
			}
			l.raw("}").end();
		}
		List<DomainFolder> folders = new ArrayList<>(List.of(folder.getFolders()));
		folders.sort(Comparator.comparing(DomainFolder::getName, CODE_POINTS));
		for (DomainFolder sub : folders) {
			dumpFolder(l, sub);
		}
	}

	/** One JSON line, escaped as geryon-cli escapes it so equal listings are equal bytes. */
	private static final class Line {
		private final OutputStream os;
		private final StringBuilder sb = new StringBuilder();

		Line(OutputStream os) {
			this.os = os;
		}

		Line raw(String s) {
			sb.append(s);
			return this;
		}

		Line num(long v) {
			sb.append(v);
			return this;
		}

		Line bool(boolean v) {
			sb.append(v);
			return this;
		}

		Line str(String s) {
			if (s == null) {
				sb.append("null");
				return this;
			}
			sb.append('"');
			for (int i = 0; i < s.length(); i++) {
				char c = s.charAt(i);
				if (c == '"' || c == '\\') {
					sb.append('\\').append(c);
				}
				else if (c < 0x20) {
					sb.append("\\u00").append(Character.forDigit(c >> 4, 16))
							.append(Character.forDigit(c & 0xf, 16));
				}
				else {
					sb.append(c);
				}
			}
			sb.append('"');
			return this;
		}

		void end() throws IOException {
			sb.append('\n');
			os.write(sb.toString().getBytes(StandardCharsets.UTF_8));
			sb.setLength(0);
		}
	}
}
