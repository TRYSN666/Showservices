import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import showservices as app


def service(name="app.service", path="/opt/app", ports=()):
    return dict(name=name, path=path, ports=list(ports), status="active",
                substate="running", kind="systemd", pid=123,
                description="Example service", fragment="/etc/systemd/system/" + name,
                cgroup="/system.slice/" + name)


def snapshot(services):
    return dict(services=services, scanned_at=0, scan_ms=1)


class ProjectTests(unittest.TestCase):
    def test_same_basename_different_paths_stay_separate(self):
        projects = app.build_projects([
            service("a.service", "/opt/app"),
            service("b.service", "/srv/app"),
        ])
        self.assertEqual({p["name"] for p in projects}, {"/opt/app", "/srv/app"})
        self.assertTrue(all(len(p["services"]) == 1 for p in projects))

    def test_same_path_and_timer_still_group(self):
        rows = [service("worker.service", "/opt/app/"),
                service("worker.timer", ""),
                service("other.service", "/opt/app")]
        projects = app.build_projects(rows)
        self.assertEqual(len(projects), 1)
        self.assertEqual(projects[0]["name"], "app")
        self.assertEqual(len(projects[0]["services"]), 3)

    def test_identical_nonempty_ports_still_merge(self):
        projects = app.build_projects([
            service("a.service", "/opt/a", [(8080, "tcp")]),
            service("b.service", "/srv/b", [(8080, "tcp")]),
        ])
        self.assertEqual(len(projects), 1)
        self.assertEqual(projects[0]["paths"], ["/opt/a", "/srv/b"])

    def test_prefix_groups_do_not_collide_with_path_groups(self):
        projects = app.build_projects([
            service("app-worker.service", ""),
            service("app-helper.service", ""),
            service("other.service", "/opt/app"),
        ])
        self.assertEqual(len(projects), 2)
        self.assertEqual({p["name"] for p in projects}, {"app (无路径)", "/opt/app"})


class ScanTests(unittest.TestCase):
    def test_pid_reuse_updates_port_owner_across_scans(self):
        names = ["old.service", "new.service"]
        props = {name: dict(Id=name, ActiveState="active", LoadState="loaded",
                            FragmentPath="/etc/systemd/system/" + name,
                            ControlGroup="/system.slice/" + name)
                 for name in names}
        with patch.object(app, "list_unit_names", return_value=names), \
                patch.object(app, "systemctl_show", return_value=props), \
                patch.object(app, "listen_sockets", return_value={123: [("tcp", 8080, "*:8080")]}), \
                patch.object(app, "unix_sockets", return_value={}), \
                patch.object(app, "docker_rows", return_value=[]), \
                patch.object(app, "process_rows", return_value=[]), \
                patch.object(app, "wireguard_rows", return_value=[]), \
                patch("builtins.open", side_effect=[
                    io.StringIO("0::/system.slice/old.service\n"),
                    io.StringIO("0::/system.slice/new.service\n")]):
            first = {s["name"]: s["ports"] for s in app.scan()["services"]}
            second = {s["name"]: s["ports"] for s in app.scan()["services"]}
        self.assertEqual(first, {"old.service": [(8080, "tcp")], "new.service": []})
        self.assertEqual(second, {"old.service": [], "new.service": [(8080, "tcp")]})

    def test_custom_names_sharing_system_prefix_are_included(self):
        for name in ("ssh-monitor.service", "docker-backup.service", "apt-business.service"):
            with self.subTest(name=name):
                self.assertTrue(app.unit_is_user(name, dict(
                    LoadState="loaded", FragmentPath="/etc/systemd/system/" + name,
                    ExecStart="/opt/monitor/server")))

    def test_system_names_and_explicit_namespaces_stay_excluded(self):
        for name in ("ssh.service", "docker.service", "getty@tty1.service",
                     "systemd-networkd.service", "user@1000.service", "snap.test.service"):
            with self.subTest(name=name):
                self.assertTrue(app.deny_hit(name))


class DiscoveryTests(unittest.TestCase):
    @staticmethod
    def process(exe, ppid=1, cgroups=(), args=None, cwd="/root"):
        return dict(exe=exe, ppid=ppid, cgroups=list(cgroups),
                    args=args or [exe], cwd=cwd, comm=Path(exe).name)

    def test_processes_group_helpers_and_exclude_owned_processes(self):
        proc = self.process
        processes = {
            101: proc("/root/software/codex/bin/codex"),
            102: proc("/root/software/codex/bin/codex-code-mode-host", ppid=101),
            103: proc("/bin/dash", ppid=101, args=["sh", "-c", "helper"]),
            104: proc("/root/software/codex/bin/codex"),
            200: proc("/root/software/antigravity/server/bin/language_server"),
            300: proc("/opt/example/server", cgroups=["/system.slice/example.service/child"]),
            301: proc("/opt/example/child", ppid=300),
            400: proc("/opt/container/server", cgroups=["/system.slice/docker-abcdef.scope"]),
            401: proc("/opt/container/child", ppid=400),
            402: proc("/opt/container2/server", cgroups=["/docker/abcdef"]),
            500: proc("/opt/tool/server", ppid=os.getpid()),
            600: proc("/usr/bin/ls", cwd="/root/software/codex"),
        }
        existing = service("example.service", "/opt/example")
        existing["cgroup"] = "/system.slice/example.service"
        socks = {103: [("tcp", 12345, "*:12345")], 200: [("tcp", 23456, "*:23456")]}
        with patch.object(app, "read_processes", return_value=processes):
            rows = app.process_rows([existing], socks)
        self.assertEqual({r["name"] for r in rows}, {"codex", "antigravity"})
        codex = next(r for r in rows if r["name"] == "codex")
        self.assertEqual(codex["pids"], [101, 102, 103, 104])
        self.assertEqual(codex["ports"], [(12345, "tcp")])
        self.assertEqual(codex["pid"], 101)

    def test_process_script_and_symlink_resolution(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base / "business").mkdir()
            script = base / "business" / "server.py"
            script.write_text("pass\n")
            link = base / "launcher"
            link.symlink_to(script)
            with patch.object(app, "USER_PATH_ROOTS", (directory,)):
                process = self.process("/usr/bin/python3", args=["python3", "server.py"], cwd=str(script.parent))
                self.assertEqual(app.process_project(process), str(script.parent))
                self.assertEqual(app.process_project(self.process(str(link))), str(script.parent))
                process["args"] = ["python3", "-c", "temporary command"]
                self.assertEqual(app.process_project(process), "")

    def test_system_program_can_belong_to_user_configuration_via_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            env = base / "business.env"
            env.touch()
            link = base / "linked.env"
            link.symlink_to(env)
            props = dict(LoadState="loaded", FragmentPath="/usr/lib/systemd/system/example.service",
                         ExecStart="/usr/bin/example", EnvironmentFiles=str(link))
            with patch.object(app, "USER_PATH_ROOTS", (directory,)):
                self.assertTrue(app.unit_is_user("example.service", props))
                self.assertEqual(app.extract_path(props), app.project_root(str(env)))

    def test_wireguard_config_symlink_without_reading_secrets(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            target = base / "business" / "config"
            target.mkdir(parents=True)
            (target / "wg0.conf").write_text("PrivateKey=must-not-be-read\n")
            link = base / "wireguard"
            link.symlink_to(target, target_is_directory=True)
            props = dict(LoadState="loaded", FragmentPath="/usr/lib/systemd/system/wg-quick@.service",
                         ExecStart="/usr/bin/wg-quick up wg0")
            with patch.object(app, "WIREGUARD_CONFIG_DIR", link), \
                    patch.object(Path, "read_text", side_effect=AssertionError("Must not read keys")):
                self.assertTrue(app.unit_is_user("wg-quick@wg0.service", props))
                self.assertEqual(app.unit_config_path("wg-quick@wg0.service"), app.project_root(str(target)))
                self.assertFalse(app.unit_is_user("wg-quick@missing.service", props))
                self.assertEqual(app.unit_config_path("wg-quick@../private.service"), "")

    def test_wireguard_port_query_only_requests_listen_port(self):
        with patch.object(app.shutil, "which", return_value="/usr/bin/wg"), \
                patch.object(app, "run", return_value="51820\n") as run:
            self.assertEqual(app.wireguard_ports("wg-quick@wg0.service"), [(51820, "udp")])
            run.assert_called_once_with(["wg", "show", "wg0", "listen-port"])
        with patch.object(app, "run", return_value=""):
            self.assertEqual(app.wireguard_ports("wg-quick@wg0.service"), [])

    def test_process_detail_has_pid_and_path_but_no_unit_editor(self):
        row = service()
        row.update(kind="process", fragment="")
        self.assertEqual([a[0] for a in app._detail_actions(row)], ["业务路径", "PID"])


class PortDiscoveryTests(unittest.TestCase):
    def test_ss_ipv4_ipv6_udp_and_multi_owner(self):
        text = '\n'.join([
            'tcp LISTEN 0 4096 [::]:9090 [::]:* users:(("app",pid=42,fd=3),("systemd",pid=1,fd=4))',
            'udp UNCONN 0 0 0.0.0.0:36633 0.0.0.0:* users:(("codex",pid=50,fd=5))',
            'ESTAB 0 0 127.0.0.1:50000 1.2.3.4:443 users:(("app",pid=42,fd=6))',
        ])
        parsed = app.parse_inet_sockets(text)
        self.assertEqual(parsed[42], [("tcp", 9090, "[::]:9090")])
        self.assertEqual(parsed[1], parsed[42])
        self.assertEqual(parsed[50], [("udp", 36633, "0.0.0.0:36633")])

    def test_codex_unix_listener_is_visible_without_tcp_port(self):
        with patch.object(app, "run", return_value='u_str LISTEN 0 4096 /run/codex.sock 123 * 0 users:(("codex",pid=50,fd=3))'), \
                patch.object(app.shutil, "which", return_value="ss"):
            sockets = app.unix_sockets()
        row = service("codex")
        row.update(kind="process", pid=50, pids=[50])
        app.attach_unix_sockets([row], sockets)
        self.assertEqual(row["unix_sockets"], ["/run/codex.sock"])
        self.assertEqual(app.service_endpoints(row), "unix")
        self.assertIn("unix", app.render_table(snapshot([row])))

    def test_socket_activated_vendor_service_is_discovered_once(self):
        props = {
            "cockpit.service": dict(Id="cockpit.service", ActiveState="inactive",
                FragmentPath="/usr/lib/systemd/system/cockpit.service"),
            "cockpit.socket": dict(Id="cockpit.socket", ActiveState="active",
                FragmentPath="/usr/lib/systemd/system/cockpit.socket",
                DropInPaths="/etc/systemd/system/cockpit.socket.d/listen.conf",
                Listen="127.0.0.1:9090 (Stream) [::]:9090 (Stream) /run/test.sock (Stream)",
                Triggers="cockpit.service"),
        }
        with patch.object(app, "list_unit_names", return_value=set(props)), \
                patch.object(app, "systemctl_show", return_value=props), \
                patch.object(app, "listen_sockets", return_value={}), \
                patch.object(app, "unix_sockets", return_value={}), \
                patch.object(app, "docker_rows", return_value=[]), \
                patch.object(app, "process_rows", return_value=[]), \
                patch.object(app, "wireguard_rows", return_value=[]):
            rows = app.scan()["services"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["name"], "cockpit.service")
        self.assertEqual(rows[0]["ports"], [(9090, "tcp")])

    def test_vendor_service_local_override_is_user_business(self):
        self.assertTrue(app.unit_is_user("example.service", dict(
            FragmentPath="/usr/lib/systemd/system/example.service",
            DropInPaths="/etc/systemd/system/example.service.d/local.conf")))

    def docker_fixture(self, mode, published=None):
        return dict(Id="abc123", Name="/example", State=dict(Pid=42, Running=True, Status="running"),
                    Config=dict(Image="example", Labels={}, ExposedPorts={"9999/tcp": {}}),
                    HostConfig=dict(NetworkMode=mode), NetworkSettings=dict(Ports=published or {}))

    def docker_scan(self, container, host_socks=None, internal=""):
        def run(cmd, **kwargs):
            if cmd[:2] == ["docker", "ps"]: return "abc123\n"
            if cmd[:2] == ["docker", "inspect"]: return json.dumps([container])
            if cmd[0] == "nsenter": return internal
            raise AssertionError(cmd)
        with patch.object(app, "run", side_effect=run), \
                patch.object(app.shutil, "which", side_effect=lambda name: name), \
                patch.object(app, "proc_cgroup", side_effect=lambda pid: ["/system.slice/docker-abc123.scope"] if pid in (42,43) else ["/system.slice/other.service"]):
            return app.docker_rows(host_socks or {})[0]

    def test_docker_host_ports_include_children_exclude_neighbors(self):
        row = self.docker_scan(self.docker_fixture("host"), {
            43: [("tcp",8090,"*:8090")], 99: [("tcp",22,"*:22")]})
        self.assertEqual(row["ports"], [(8090, "tcp")])
        self.assertEqual(row["pid"], 42)
        self.assertEqual(row["port_scope"], "host")

    def test_docker_bridge_observed_ports_not_expose_declarations(self):
        row = self.docker_scan(self.docker_fixture("bridge"), internal=
            'tcp LISTEN 0 100 *:5432 *:* users:(("postgres",pid=43,fd=3))\n'
            'udp UNCONN 0 0 127.0.0.11:45678 *:* users:(("dockerd",pid=99,fd=4))')
        self.assertEqual(row["ports"], [(5432, "tcp")])
        self.assertEqual(row["declared_ports"], ["9999/tcp"])
        self.assertIn("容器内", app.service_endpoints(row))

    def test_docker_published_and_internal_ports_stay_distinct(self):
        row = self.docker_scan(self.docker_fixture("bridge", {"80/tcp": [
            dict(HostIp="0.0.0.0", HostPort="18081"), dict(HostIp="::", HostPort="18081")]}),
            internal='tcp LISTEN 0 100 *:80 *:* users:(("http",pid=42,fd=3))')
        self.assertEqual(row["ports"], [(18081, "tcp")])
        self.assertEqual(row["container_ports"], [(80, "tcp")])

    def test_same_container_internal_port_does_not_merge_projects(self):
        rows = [service("a", "/opt/a", [(80,"tcp")]), service("b", "/opt/b", [(80,"tcp")])]
        for row in rows: row.update(kind="docker", port_scope="container")
        self.assertEqual(len(app.build_projects(rows)), 2)

    def test_python_module_server_uses_business_workdir_only_when_listening(self):
        process = DiscoveryTests.process("/usr/bin/python3", args=["python3", "-m", "http.server"], cwd="/root/software/example")
        self.assertEqual(app.process_project(process), "")
        process["listening"] = True
        self.assertEqual(app.process_project(process), "/root/software/example")

    def test_query_failure_is_reported(self):
        with patch.object(app.subprocess, "run", return_value=Mock(returncode=1,stdout="")):
            app._scan_warnings.clear()
            app.run(["docker", "ps"])
            self.assertTrue(app._scan_warnings)
        app._scan_warnings.clear()

    def test_wireguard_kernel_interface_without_wgquick_is_not_lost(self):
        with patch.object(app.shutil, "which", return_value="wg"), \
                patch.object(app, "run", return_value="wg0 34778\nwgdlab 51871\n"), \
                patch.object(app, "unit_config_path", return_value=""):
            rows = app.wireguard_rows([service("wg-quick@wg0.service")])
        self.assertEqual([r["name"] for r in rows], ["wireguard:wgdlab"])
        self.assertEqual(rows[0]["ports"], [(51871, "udp")])

    def test_system_installed_listener_is_included_without_duplicate_service(self):
        proc = DiscoveryTests.process
        processes = {42: proc("/usr/lib/example/server"),
                     43: proc("/usr/lib/managed/server", cgroups=["/system.slice/managed.service"]),
                     44: proc("/usr/bin/docker-proxy")}
        sockets = {pid: [("tcp", port, "*:%d" % port)] for pid,port in [(42,9090),(43,8080),(44,3000)]}
        managed = service("managed.service")
        managed["cgroup"] = "/system.slice/managed.service"
        with patch.object(app, "read_processes", return_value=processes):
            rows = app.process_rows([managed], sockets)
        self.assertEqual([r["pid"] for r in rows], [42])
        self.assertEqual(rows[0]["ports"], [(9090, "tcp")])


class TuiTests(unittest.TestCase):
    def test_detail_actions_skip_unavailable_fields(self):
        row = service()
        row.update(path="", pid=0, kind="docker", fragment="docker container")
        self.assertEqual(app._detail_actions(row), [])

    def test_detail_replaces_tui_with_shell_or_opens_nano_with_argv(self):
        with tempfile.TemporaryDirectory() as directory:
            unit = Path(directory) / "example ; unit.service"
            unit.write_text("[Service]\n")
            row = service(path=directory)
            row.update(pid=os.getpid(), fragment=str(unit))
            state = app._Tui(snapshot([row]))
            state.view = "detail"
            screen = Mock()
            for index, command, cwd in [
                (0, ["/bin/bash", "-i"], directory),
                (1, ["/bin/bash", "-i"], "/proc/%d" % os.getpid()),
                (2, ["/usr/bin/nano", "--", str(unit)], None),
            ]:
                with self.subTest(index=index), \
                        patch.dict(os.environ, SHELL="/bin/bash"), \
                        patch.object(app.shutil, "which", return_value="/usr/bin/nano"), \
                        patch.object(app.subprocess, "call", return_value=0) as launch, \
                        patch.object(app.os, "execvpe") as replace, \
                        patch.object(app.os, "chdir") as chdir, \
                        patch.multiple(app.curses, def_prog_mode=Mock(), endwin=Mock(),
                                       reset_prog_mode=Mock(), curs_set=Mock()), \
                        patch("sys.stdout", new_callable=io.StringIO):
                    state.di = index
                    app._open_detail(screen, state)
                    if index < 2:
                        replace.assert_called_once_with(command[0], command, os.environ)
                        self.assertEqual(chdir.call_args_list[0], unittest.mock.call(cwd))
                        launch.assert_not_called()
                    else:
                        launch.assert_called_once_with(command, cwd=cwd)
                        replace.assert_not_called()
                    app.curses.reset_prog_mode.assert_called_once()
                    self.assertEqual(state.view, "detail")
                    self.assertEqual(state.di, index)
            screen.clearok.assert_called_with(True)

    def test_failed_launch_restores_terminal(self):
        state = app._Tui(snapshot([service(path="/proc")]))
        with patch.object(app.os, "execvpe", side_effect=OSError("test error")), \
                patch.multiple(app.curses, def_prog_mode=Mock(), endwin=Mock(),
                               reset_prog_mode=Mock(), curs_set=Mock()), \
                patch("sys.stdout", new_callable=io.StringIO):
            app._open_detail(Mock(), state)
            app.curses.reset_prog_mode.assert_called_once()
        self.assertIn("test error", state.detail_message)

    def test_missing_directory_or_nano_does_not_leave_tui(self):
        state = app._Tui(snapshot([service()]))
        with patch.object(app.os.path, "isdir", return_value=False), \
                patch.object(app.curses, "endwin") as endwin:
            app._open_detail(Mock(), state)
            self.assertIn("目录不存在", state.detail_message)
            endwin.assert_not_called()
        state.di = 2
        with patch.object(app.os.path, "isfile", return_value=True), \
                patch.object(app.shutil, "which", return_value=None), \
                patch.object(app.curses, "endwin") as endwin:
            app._open_detail(Mock(), state)
            self.assertIn("未安装 nano", state.detail_message)
            endwin.assert_not_called()

    def test_detail_keys_select_and_activate_without_closing(self):
        screen = Mock()
        screen.getmaxyx.return_value = (24, 120)
        # Enter project/detail; select PID, unit, then PID again; activate; back out.
        screen.getch.side_effect = [10, 10, ord("j"), ord("j"), ord("k"),
                                   10, ord("q"), ord("q"), ord("q")]
        selected = []
        def activate(screen, state):
            selected.append((state.view, state.di))
        with patch.object(app, "_init_colors"), patch.object(app.curses, "curs_set"), \
                patch.object(app, "_draw_detail"), \
                patch.object(app, "_open_detail", side_effect=activate):
            app._tui_loop(screen, snapshot([service()]))
        self.assertEqual(selected, [("detail", 1)])

    def test_empty_refresh_returns_home_and_can_recover(self):
        for view in ("projects", "services", "detail"):
            with self.subTest(view=view):
                state = app._Tui(snapshot([service()]))
                state.view = view
                state.off = {"projects": 9, "services": 9}
                with patch.object(app, "scan", return_value=snapshot([])):
                    state.rescan()
                self.assertEqual(state.view, "projects")
                self.assertEqual(state.svcs, [])
                self.assertEqual(state.off, {"projects": 0, "services": 0})
                screen = Mock()
                screen.getmaxyx.return_value = (24, 120)
                app._draw(screen, state)
                with patch.object(app, "scan", return_value=snapshot([service()])):
                    state.rescan()
                self.assertEqual(state.proj["name"], "app")

    def test_refresh_from_service_screen_runs_without_crashing(self):
        screen = Mock()
        screen.getmaxyx.return_value = (24, 120)
        screen.getch.side_effect = [10, ord("r"), ord("q")]
        with patch.object(app, "_init_colors"), patch.object(app.curses, "curs_set"), \
                patch.object(app, "scan", return_value=snapshot([])):
            app._tui_loop(screen, snapshot([service()]))
        self.assertEqual(screen.getch.call_count, 3)

    def test_detail_is_drawn_after_parent_screen_refresh(self):
        state = app._Tui(snapshot([service()]))
        state.view = "detail"
        calls = Mock()
        screen = Mock()
        calls.attach_mock(screen, "screen")
        with patch.object(app, "_draw_services"), patch.object(app, "_draw_detail") as detail:
            calls.attach_mock(detail, "detail")
            app._draw(screen, state)
        self.assertLess(calls.mock_calls.index(unittest.mock.call.screen.refresh()),
                        calls.mock_calls.index(unittest.mock.call.detail(screen, state)))


if __name__ == "__main__":
    unittest.main()
