package com.xebyte.offline;

import com.xebyte.core.Response;
import com.xebyte.headless.HeadlessManagementService;
import com.xebyte.headless.HeadlessProgramProvider;
import ghidra.framework.data.DomainFileProxy;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.Project;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.Assert.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

/**
 * The headless endpoints that close the open project closed it over edits that could not be
 * saved, and answered success. They refuse now, as {@code close_program} does.
 */
public class ProjectCloseKeepsEditsTest {

    @Rule
    public TemporaryFolder tmp = new TemporaryFolder();

    private Project project;
    private HeadlessProgramProvider provider;
    private HeadlessManagementService service;

    @Before
    public void openProject() {
        project = mock(Project.class);
        provider = new HeadlessProgramProvider(project);
        service = new HeadlessManagementService(provider, null);
    }

    private Program edited(String path, Class<? extends DomainFile> fileType) {
        Program p = mock(Program.class);
        DomainFile df = mock(fileType);
        when(df.getPathname()).thenReturn(path);
        when(p.getName()).thenReturn(path.substring(1));
        when(p.getDomainFile()).thenReturn(df);
        when(p.isChanged()).thenReturn(true);
        provider.trackOpenProgram(p);
        return p;
    }

    private void assertRefused(Response r, Program program) {
        assertTrue(r.toJson(), r instanceof Response.Err);
        assertTrue(r.toJson(), r.toJson().contains("/copy"));
        assertTrue(r.toJson(), r.toJson().contains("save=false"));
        verify(program, never()).release(any());
        verify(project, never()).close();
        assertTrue(provider.hasProject());
    }

    @Test
    public void closeProjectRefusesUntilTheEditsAreDiscarded() {
        Program copy = edited("/copy", DomainFileProxy.class);

        assertRefused(service.closeProject(), copy);

        provider.closeProgram(copy, false);
        Response closed = service.closeProject();
        assertTrue(closed.toJson(), closed instanceof Response.Ok);
        verify(project).close();
    }

    @Test
    public void createProjectRefusesRatherThanClosingTheOpenOne() {
        Program copy = edited("/copy", DomainFileProxy.class);
        assertRefused(service.createProject(tmp.getRoot().getPath(), "New"), copy);
        assertEquals("nothing may be created", 0, tmp.getRoot().list().length);
    }

    @Test
    public void openProjectRefusesRatherThanClosingTheOpenOne() throws Exception {
        Program copy = edited("/copy", DomainFileProxy.class);
        assertRefused(service.openProject(tmp.newFile("Other.gpr").getPath()), copy);
    }

    @Test
    public void closeProjectSavesTheEditsItCan() throws Exception {
        Program program = edited("/file", DomainFile.class);
        DomainFile file = program.getDomainFile();
        AtomicBoolean changed = new AtomicBoolean(true);
        when(program.isChanged()).thenAnswer(inv -> changed.get());
        doAnswer(inv -> {
            changed.set(false);
            return null;
        }).when(file).save(any(TaskMonitor.class));

        Response closed = service.closeProject();

        assertTrue(closed.toJson(), closed instanceof Response.Ok);
        verify(file).save(any(TaskMonitor.class));
        verify(program).release(any());
        verify(project).close();
    }
}
