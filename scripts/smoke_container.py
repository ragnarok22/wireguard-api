"""Exercise API configs, DNS, IPv4 NAT, persistence, and active revocation."""

import base64
import json
import os
import sys
import uuid

if __package__:
    from . import smoke_helpers
else:
    import smoke_helpers

TRAFFIC_SCRIPT = """
import json
import os
import sys
import time
import urllib.request

state = {'attempts': 0, 'successes': 0, 'consecutive_failures': 0, 'source': None}
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
while True:
    try:
        with opener.open(sys.argv[1], timeout=2) as response:
            state['source'] = response.read().decode()
        state['successes'] += 1
        state['consecutive_failures'] = 0
    except (OSError, urllib.error.URLError):
        state['consecutive_failures'] += 1
    state['attempts'] += 1
    with open('/tmp/traffic.next', 'w') as output:
        json.dump(state, output)
    os.replace('/tmp/traffic.next', '/tmp/traffic.json')
    time.sleep(0.1)
"""


def smoke_test(image: str) -> None:
    name = f"wireguard-api-smoke-{uuid.uuid4().hex[:12]}"
    volume, network = f"{name}-config", f"{name}-net"
    egress_network = f"{name}-egress"
    client, target = f"{name}-client", f"{name}-target"
    token = uuid.uuid4().hex
    smoke = smoke_helpers.DockerSmoke("Smoke test", 300)
    command, wait_for = smoke.command, smoke.wait_for

    def request(
        path: str,
        method: str = "GET",
        body: dict | None = None,
        auth: str | None = token,
    ) -> tuple[int, str]:
        return smoke.api_request(name, path, method, body, token=auth)

    def wait_ready() -> None:
        wait_for(lambda: request("/readyz", auth=None)[0] == 200, "readiness")
        assert request("/livez", auth=None)[0] == 200
        for path in ("/livez", "/readyz"):
            assert json.loads(request(path, auth=None)[1])["version"] == product_version
        assert (
            json.loads(request("/openapi.json", auth=None)[1])["info"]["version"]
            == product_version
        )
        command("exec", name, "wg", "show", "wgtest")
        smoke.check_server_key(name)

    def peer_keys() -> set[str]:
        return set(command("exec", name, "wg", "show", "wgtest", "peers").splitlines())

    def create(body: dict) -> dict:
        status, content = request("/v1/peers", "POST", body)
        assert status in (201, 202), f"Create returned HTTP {status}"
        result = json.loads(content)
        assert result["operation"]["id"] and result["operation"]["status"]
        wait_for(
            lambda: result["peer"]["public_key"] in peer_keys(), "peer application"
        )
        return result

    def start_server() -> None:
        command(
            "run",
            "--detach",
            "--name",
            name,
            "--platform",
            platform,
            "--network",
            egress_network,
            "--cap-add",
            "NET_ADMIN",
            "--cpus",
            "0.5",
            "--memory",
            "256m",
            "--memory-swap",
            "256m",
            "--sysctl",
            "net.ipv4.conf.all.src_valid_mark=1",
            "--sysctl",
            "net.ipv4.ip_forward=1",
            "--env",
            f"API_TOKEN={token}",
            "--env",
            "SERVER_ENDPOINT=node.smoke.test:51820",
            "--env",
            "CLIENT_DNS=192.0.2.53",
            "--env",
            "WG_EGRESS_INTERFACE=eth0",
            "--env",
            "WG_INTERFACE=wgtest",
            "--env",
            "WG_MTU=1380",
            "--env",
            "CLIENT_MTU=1280",
            "--env",
            "WG_SERVER_ADDRESS=10.77.0.1/24",
            "--env",
            "WG_RECONCILE_INTERVAL=0.25",
            "--env",
            "WG_SNAPSHOT_TTL=0.1",
            "--env",
            "WG_TELEMETRY_INTERVAL=0.25",
            "--mount",
            f"type=volume,source={volume},target=/config",
            image,
        )
        command("network", "connect", "--alias", "node.smoke.test", network, name)
        wait_ready()

    try:
        platform = smoke.image_platform(image)
        product_version = command(
            "run",
            "--rm",
            "--platform",
            platform,
            "--network",
            "none",
            "--entrypoint",
            "python",
            image,
            "-c",
            "from version import VERSION; print(VERSION)",
        )
        if expected_version := os.environ.get("EXPECTED_VERSION"):
            assert product_version == expected_version, (
                "Published product version mismatch"
            )
            labels = json.loads(
                command(
                    "image", "inspect", image, "--format", "{{json .Config.Labels}}"
                )
            )
            assert labels["org.opencontainers.image.version"] == expected_version
            assert (
                labels["org.opencontainers.image.revision"]
                == os.environ["EXPECTED_REVISION"]
            )
            assert platform == os.environ["EXPECTED_PLATFORM"], (
                "Wrong native architecture"
            )
        command("volume", "create", volume)
        command("network", "create", network)
        command("network", "create", egress_network)
        target_ip = smoke.start_target(image, platform, target, egress_network)
        start_server()
        command(
            "exec",
            name,
            "python",
            "-c",
            "import sys; assert sys.version_info >= (3, 14); "
            "import api, routes, health, metrics, wireguard, storage, settings, "
            "models, service, errors, keys, configuration, version, bootstrap",
        )
        assert request("/v1/peers", auth=None)[0] == 401
        assert request("/v1/peers", auth="invalid")[0] == 403
        for path in ("/v1/stats", "/v1/system"):
            assert request(path, auth=None)[0] == 401
            assert request(path, auth="invalid")[0] == 403

        def resources_ready() -> bool:
            status, content = request("/v1/system")
            if status != 200:
                return False
            info = json.loads(content)
            return info["cpu"]["status"] == "available"

        wait_for(resources_ready, "container resource sampling")
        info = json.loads(request("/v1/system")[1])
        assert info["runtime"]["api_version"] == product_version
        assert (
            info["status"] == "available" and info["resource_scope"] == "current_cgroup"
        )
        assert info["cpu"]["capacity_cores"] == 0.5
        assert info["cpu"]["total_usage_seconds"] > 0
        assert info["cpu"]["usage_percent"] >= 0
        assert info["memory"]["limit_bytes"] == 256 * 1024 * 1024
        assert info["memory"]["capacity_bytes"] == 256 * 1024 * 1024
        assert 0 < info["memory"]["used_bytes"] < info["memory"]["limit_bytes"]
        assert info["disk"]["scope"] == "data_filesystem"
        assert info["sample"]["age_seconds"] < 3
        assert json.loads(request("/v1/peers")[1]) == {"items": [], "next_cursor": None}
        server_key = json.loads(request("/v1/server")[1])["public_key"]
        assert server_key == command("exec", name, "wg", "show", "wgtest", "public-key")

        # Exercise generated slash-containing public keys too, with a bounded
        # search. Deleted candidates are fully reconciled before address reuse.
        for _ in range(32):
            generated = create(
                {
                    "key_mode": "generated",
                    "name": "Laptop",
                    "external_id": "asset-42",
                    "dns": target_ip,
                }
            )
            candidate = generated["peer"]
            if "/" in candidate["public_key"]:
                break
            candidate_path = f"/v1/peers/{candidate['id']}"
            assert request(candidate_path, "DELETE")[0] in (202, 204)
            wait_for(
                lambda candidate=candidate, candidate_path=candidate_path: (
                    candidate["public_key"] not in peer_keys()
                    and request(candidate_path)[0] == 404
                ),
                "generated candidate deletion",
            )
        else:
            raise RuntimeError(
                "No generated slash-containing public key in 32 attempts"
            )
        peer = generated["peer"]
        public_key, private_key = peer["public_key"], generated["private_key"]
        for key in (public_key, private_key, server_key):
            assert (
                base64.b64encode(base64.b64decode(key, validate=True)).decode() == key
            )
            assert len(base64.b64decode(key)) == 32
        assert peer["address"] == "10.77.0.2"
        assert (
            generated["client_config"] and "[Interface]" in generated["client_config"]
        )
        assert peer["dns"] == peer["effective_dns"] == target_ip
        assert f"DNS = {target_ip}" in generated["client_config"].splitlines()
        assert peer["psk_enabled"]
        psk = next(
            line.removeprefix("PresharedKey = ")
            for line in generated["client_config"].splitlines()
            if line.startswith("PresharedKey = ")
        )
        assert len(base64.b64decode(psk, validate=True)) == 32
        assert (
            command("exec", name, "stat", "-c", "%a", "/config/psk_master.key") == "600"
        )
        path = f"/v1/peers/{peer['id']}"
        usage_path = f"{path}/stats"
        assert request(usage_path, auth=None)[0] == 401
        assert request(usage_path, auth="invalid")[0] == 403
        assert json.loads(request(path)[1])["public_key"] == public_key
        template = json.loads(request(f"{path}/config-template")[1])["config"]
        assert "[Interface]" in template and "[Peer]" in template
        assert "MTU = 1280" in template.splitlines()
        assert f"DNS = {target_ip}" in template.splitlines()
        assert psk not in template and "<YOUR_PRESHARED_KEY>" in template

        # A canonical deterministic slash-containing key must work via stable IDs.
        slash_key = base64.b64encode(bytes([255]) * 32).decode()
        external = create(
            {
                "key_mode": "external",
                "public_key": slash_key,
                "address": "10.77.0.9",
                "use_psk": False,
            }
        )
        assert external["private_key"] is None and external["client_config"] is None
        external_path = f"/v1/peers/{external['peer']['id']}"
        assert json.loads(request(external_path)[1])["public_key"] == slash_key
        assert external["peer"]["dns"] is None
        assert external["peer"]["effective_dns"] == "192.0.2.53"
        status, content = request(f"{external_path}/config-template")
        assert status == 200
        assert "DNS = 192.0.2.53" in json.loads(content)["config"].splitlines()
        psk_path = f"{external_path}/psk"
        status, content = request(f"{psk_path}/prepare", "POST")
        assert status == 200
        prepared = json.loads(content)
        assert "PresharedKey = " in prepared["client_config"]
        assert "DNS = 192.0.2.53" in prepared["client_config"].splitlines()
        assert "MTU = 1280" in prepared["client_config"].splitlines()
        assert psk not in prepared["client_config"]
        assert not json.loads(request(external_path)[1])["psk_enabled"]
        status, content = request(
            psk_path, "PUT", {"preparation_id": prepared["preparation_id"]}
        )
        assert status == 200 and json.loads(content)["applied"]
        assert json.loads(request(external_path)[1])["psk_enabled"]
        status, content = request(psk_path, "DELETE")
        assert status == 200 and json.loads(content)["applied"]
        assert not json.loads(content)["psk_enabled"]
        status, content = request("/v1/peers")
        assert status == 200 and len(json.loads(content)["items"]) == 2
        status, content = request(
            "/v1/peers?name=ApT&state=active&psk_enabled=true&limit=1"
        )
        filtered = json.loads(content)
        assert status == 200 and filtered["next_cursor"] is None
        assert [item["id"] for item in filtered["items"]] == [peer["id"]]

        def metrics_ready() -> bool:
            status, content = request("/metrics", auth=None)
            return (
                status == 200
                and "wireguard_peers_total 2.0" in content
                and "wireguard_available 1.0" in content
            )

        wait_for(metrics_ready, "fresh available peer metrics")
        metrics = request("/metrics", auth=None)[1]
        assert "wireguard_interface_mtu_bytes 1380.0" in metrics
        assert "wireguard_netns_stats_available 1.0" in metrics
        for counter in ("ipv4_fragmentation_failures", "tcp_retransmitted_segments"):
            assert f"# TYPE wireguard_netns_{counter}_total counter" in metrics

        def vpn_stats_ready() -> bool:
            status, content = request("/v1/stats")
            return status == 200 and json.loads(content)["peers"]["applied"] == 2

        wait_for(vpn_stats_ready, "VPN summary sampling")
        stats = json.loads(request("/v1/stats")[1])
        assert stats["peers"]["registered"] == 2
        assert stats["pool"]["reserved"] == 2
        assert stats["pending_operations"] == 0

        smoke.start_client(image, platform, client, network)

        def configure_client() -> None:
            # Apply the exact API response, including address, DNS and full routing.
            smoke.write_config(client, generated["client_config"])
            try:
                command(
                    "exec",
                    client,
                    "sh",
                    "-c",
                    "wg-quick up /tmp/wgc.conf > /tmp/wg-quick.log 2>&1",
                )
            except smoke_helpers.DockerCommandError:
                details = command("exec", client, "cat", "/tmp/wg-quick.log")
                for secret in (private_key, public_key, server_key, psk, token):
                    details = details.replace(secret, "<redacted>")
                print(f"Client setup failed:\n{details}", file=sys.stderr)
                raise
            route = command("exec", client, "ip", "route", "get", target_ip)
            assert "dev wgc" in route, "Egress must use the API's full-tunnel route"
            assert command("exec", client, "cat", "/sys/class/net/wgc/mtu") == "1280"
            resolver = command("exec", client, "cat", "/etc/resolv.conf")
            assert f"nameserver {target_ip}" in resolver, "API DNS was not applied"

        configure_client()
        server_ip = smoke.ip(name, egress_network)
        # Require bootstrap's scoped FORWARD rules to permit both directions.
        command("exec", name, "iptables", "-P", "FORWARD", "DROP")

        def nat_traffic() -> bool:
            return smoke.http_source(client, target_ip) == server_ip

        def dns_traffic() -> bool:
            resolved = command(
                "exec",
                client,
                "python",
                "-c",
                "import socket; print(socket.gethostbyname('egress.smoke.test'))",
            )
            return (
                resolved == target_ip
                and smoke.http_source(client, "egress.smoke.test") == server_ip
            )

        wait_for(nat_traffic, "tunnel HTTP traffic and subnet-scoped NAT", 30)
        wait_for(dns_traffic, "API-configured DNS and HTTP by resolved hostname", 30)
        rules = command(
            "exec", name, "iptables", "-t", "mangle", "-L", "FORWARD", "-n", "-v", "-x"
        )
        matches = [
            int(line.split()[0])
            for line in rules.splitlines()
            if "wireguard-api-mss" in line
        ]
        assert len(matches) == 2 and min(matches) > 0, (
            "Both MSS rules must see TCP traffic"
        )

        command(
            "exec",
            "--detach",
            client,
            "python",
            "-u",
            "-c",
            TRAFFIC_SCRIPT,
            f"http://{target_ip}:8080/",
        )

        def traffic_state() -> dict:
            return json.loads(command("exec", client, "cat", "/tmp/traffic.json"))

        wait_for(
            lambda: (
                traffic_state()["successes"] >= 3
                and traffic_state()["source"] == server_ip
            ),
            "continuous NAT traffic",
            15,
        )

        def traffic_rates_ready() -> bool:
            assert nat_traffic()
            status, content = request("/v1/stats")
            if status != 200:
                return False
            info = json.loads(content)
            rates = info["traffic"]
            status, content = request(usage_path)
            usage = json.loads(content)
            return (
                info["handshakes"]["recent"] >= 1
                and rates["rx_bytes_per_second"] is not None
                and rates["rx_bytes_per_second"] > 0
                and rates["tx_bytes_per_second"] > 0
                and status == 200
                and usage["recently_active"]
                and usage["last_seen_at"] >= usage["last_handshake_at"] > 0
                and (usage["rx_bytes_per_second"] or 0) > 0
                and (usage["tx_bytes_per_second"] or 0) > 0
            )

        wait_for(traffic_rates_ready, "measured tunnel traffic rates", 15)
        status, content = request(path, "PATCH", {"name": "Travel laptop"})
        edited = json.loads(content)
        assert status == 200 and edited["applied"] and edited["name"] == "Travel laptop"
        for field in ("id", "address", "public_key", "external_id"):
            assert edited[field] == peer[field]
        assert nat_traffic()
        assert smoke.has_handshake(name, "wgtest", public_key)
        command("exec", client, "ping", "-c", "1", "-W", "3", "10.77.0.1")

        assert request(external_path, "DELETE")[0] in (202, 204)
        wait_for(lambda: slash_key not in peer_keys(), "peer removal")
        # Repair inherited permissive permissions without changing identity.
        command("exec", name, "chmod", "0644", "/config/server_private.key")
        usage_before = json.loads(request(usage_path)[1])
        totals = ("rx_bytes_total", "tx_bytes_total")
        assert all(usage_before[field] > 0 for field in totals)
        # Recreate, rather than merely restarting: namespace disappears, volume stays.
        command("rm", "--force", name)
        start_server()
        server_ip = smoke.ip(name, egress_network)
        assert json.loads(request("/v1/server")[1])["public_key"] == server_key
        status, content = request("/v1/peers")
        restored = json.loads(content)["items"]
        assert restored[0]["name"] == "Travel laptop"
        assert restored[0]["external_id"] == "asset-42"
        assert restored[0]["dns"] == restored[0]["effective_dns"] == target_ip
        assert psk not in content and restored[0]["psk_enabled"]
        assert status == 200 and {item["public_key"] for item in restored} == {
            public_key
        }
        wait_for(lambda: public_key in peer_keys(), "restored peer application")
        assert slash_key not in peer_keys()
        assert request(external_path)[0] == 404
        assert json.loads(request(path)[1])["public_key"] == public_key
        restored_usage = json.loads(request(usage_path)[1])
        for field in (*totals, "last_handshake_at", "last_seen_at"):
            assert restored_usage[field] >= usage_before[field], f"Lost {field}"

        # Resolve the recreated server's endpoint and reuse the original API config.
        command("exec", client, "wg-quick", "down", "/tmp/wgc.conf")
        configure_client()
        command("exec", name, "iptables", "-P", "FORWARD", "DROP")
        wait_for(nat_traffic, "restored peer tunnel HTTP/NAT", 30)
        wait_for(dns_traffic, "restored peer DNS", 30)

        def usage_increased(baseline: dict) -> bool:
            status, content = request(usage_path)
            usage = json.loads(content)
            return status == 200 and all(
                usage[field] > baseline[field] for field in totals
            )

        wait_for(
            lambda: usage_increased(restored_usage),
            "continued accounting after recreation",
            15,
        )

        def assert_blocked(reason: str) -> None:
            # A disconnected server or a missing route would also stop traffic.
            assert "dev wgc" in command("exec", client, "ip", "route", "get", target_ip)
            assert smoke.http_source(name, target_ip) == server_ip
            wait_for(
                lambda: traffic_state()["consecutive_failures"] >= 3,
                f"client traffic to fail {reason}",
                20,
            )
            blocked = traffic_state()
            wait_for(
                lambda: traffic_state()["attempts"] >= blocked["attempts"] + 3,
                f"continued traffic attempts {reason}",
                20,
            )
            assert traffic_state()["successes"] == blocked["successes"], (
                f"Client regained access {reason}"
            )

        def access_applied(state: str) -> bool:
            status, content = request(path)
            current = json.loads(content)
            return status == 200 and current["state"] == state and current["applied"]

        usage_before_hold = json.loads(request(usage_path)[1])
        assert request(f"{path}/suspend", "POST")[0] in (200, 202)
        wait_for(lambda: access_applied("suspended"), "verified suspension")
        assert public_key not in peer_keys()
        assert_blocked("during suspension")
        successes = traffic_state()["successes"]
        command("rm", "--force", name)
        start_server()
        server_ip = smoke.ip(name, egress_network)
        # Resolve the new endpoint while the hold is in force. From here on
        # the client keeps running with its original profile, including PSK.
        command("exec", client, "wg-quick", "down", "/tmp/wgc.conf")
        configure_client()
        command("exec", name, "iptables", "-P", "FORWARD", "DROP")
        assert_blocked("after suspended server recreation")
        assert traffic_state()["successes"] == successes
        assert public_key not in peer_keys() and access_applied("suspended")
        held = json.loads(request(path)[1])
        for field in (
            "id",
            "address",
            "public_key",
            "external_id",
            "name",
            "psk_enabled",
        ):
            assert held[field] == edited[field]
        assert held["observation"] is None
        held_usage = json.loads(request(usage_path)[1])
        assert all(held_usage[field] >= usage_before_hold[field] for field in totals)
        assert json.loads(request("/v1/server")[1])["reserved"] == 1
        assert request(f"{path}/resume", "POST")[0] in (200, 202)
        wait_for(lambda: access_applied("active"), "verified reactivation")
        wait_for(nat_traffic, "resumed HTTP/NAT with the original profile", 30)
        assert smoke.has_handshake(name, "wgtest", public_key)
        wait_for(
            lambda: usage_increased(held_usage), "continued accounting after resume", 15
        )
        before = traffic_state()
        wait_for(
            lambda: (
                traffic_state()["successes"] >= before["successes"] + 3
                and traffic_state()["consecutive_failures"] == 0
                and traffic_state()["source"] == server_ip
            ),
            "active traffic immediately before revocation",
            15,
        )
        assert request(path, "DELETE")[0] in (202, 204)
        wait_for(
            lambda: public_key not in peer_keys() and request(path)[0] == 404,
            "active peer revocation",
        )
        assert request(usage_path)[0] == 404
        assert_blocked("after revocation")
        print(
            "API, limited-container resources, VPN rates, persistent peer usage, "
            "PSK migration, PSK client config, MTU, TCP MSS, handshake, DNS, "
            "tunnel NAT, suspension across recreation, resume and revocation passed: "
            f"{image}"
        )
    except Exception:
        try:
            print(smoke_helpers.docker("logs", name, timeout=10), file=sys.stderr)
        except (smoke_helpers.DockerCommandError, OSError):
            pass
        raise
    finally:
        smoke_helpers.cleanup_docker(
            ("rm", "--force", "--volumes", name, client, target),
            ("network", "rm", network),
            ("network", "rm", egress_network),
            ("volume", "rm", volume),
        )


if __name__ == "__main__":
    smoke_test(sys.argv[1] if len(sys.argv) > 1 else "wireguard-api:smoke")
