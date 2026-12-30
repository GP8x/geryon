// Geryon project oracle: restores archives with Ghidra's own RestoreTask (File >
// Restore Project), so the archives Geryon writes are tested against the real reader. RestoreTask
// is package-private, hence the reflection; it has no plugin here, which it needs only to open the
// restored project in a tool (an error it ignores) or to clean up after a failure.
//
// Usage: java -cp <classes>:<Ghidra jars> GeryonRestore --install <ghidra> --list <file>
// Each list line is "<archive>\t<project dir>\t<project name>". One status line per archive goes
// to stdout: "ok\t<archive>" once the project's marker is there and the archive's save/ folder
// (Geryon's) was skipped, or "fail\t<archive>\t<message>".

import java.io.File;
import java.lang.reflect.Constructor;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.framework.model.ProjectLocator;
import ghidra.util.task.Task;
import ghidra.util.task.TaskMonitor;

public class GeryonRestore {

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
		Class<?> cls = Class.forName("ghidra.app.plugin.core.archive.RestoreTask");
		Class<?> plugin = Class.forName("ghidra.app.plugin.core.archive.ArchivePlugin");
		Constructor<?> ctor = cls.getDeclaredConstructor(ProjectLocator.class, File.class, plugin);
		ctor.setAccessible(true);
		for (String line : Files.readAllLines(new File(list).toPath(), StandardCharsets.UTF_8)) {
			if (line.isEmpty()) {
				continue;
			}
			String[] job = line.split("\t", 3);
			File gar = new File(job[0]);
			try {
				ProjectLocator locator = new ProjectLocator(job[1], job[2]);
				Task task = (Task) ctor.newInstance(locator, gar, null);
				task.run(TaskMonitor.DUMMY);
				if (!locator.getMarkerFile().isFile()) {
					System.out.println("fail\t" + gar + "\tno project after the restore");
				}
				else if (new File(locator.getProjectDir(), "save").exists()) {
					System.out.println("fail\t" + gar + "\tthe archive's save/ folder was restored");
				}
				else {
					System.out.println("ok\t" + gar);
				}
			}
			catch (Throwable t) {
				Throwable cause = t.getCause() != null ? t.getCause() : t;
				System.out.println("fail\t" + gar + "\t" + cause);
			}
		}
	}
}
