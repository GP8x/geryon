// Geryon project oracle: archives the current project to a .gar with Ghidra's own
// ArchiveTask (File > Archive Current Project), so the archive reader is tested against
// the real format. ArchiveTask is package-private, hence the reflection.
// Run by tools/oracle/project/make-fixtures.py: -postScript ArchiveFixture.java <out.gar>
//@category Geryon

import java.io.File;
import java.lang.reflect.Constructor;

import ghidra.app.script.GhidraScript;
import ghidra.framework.model.Project;
import ghidra.util.task.Task;

public class ArchiveFixture extends GhidraScript {

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length != 1) {
			throw new IllegalArgumentException("usage: ArchiveFixture.java <out.gar>");
		}
		File out = new File(args[0]);
		out.delete();
		Class<?> cls = Class.forName("ghidra.app.plugin.core.archive.ArchiveTask");
		Constructor<?> ctor = cls.getDeclaredConstructor(Project.class, File.class);
		ctor.setAccessible(true);
		Task task = (Task) ctor.newInstance(state.getProject(), out);
		task.run(monitor);
		if (!out.isFile()) {
			throw new IllegalStateException("ArchiveTask wrote nothing: " + out);
		}
	}
}
