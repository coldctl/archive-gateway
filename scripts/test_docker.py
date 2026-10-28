"""Disposable Docker lifecycle acceptance: python scripts/test_docker.py IMAGE."""
import json
import subprocess
import sys
import time
import uuid
from pathlib import Path


def docker(*args, check=True):
    result = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=180)
    if check and result.returncode:
        raise RuntimeError(result.stderr + result.stdout)
    return result


def main():
    image = sys.argv[1]
    deployment = Path(__file__).resolve().parents[1] / "deploy/docker"
    compose = json.loads(docker("compose", "--env-file", str(deployment / ".env.example"),
                                "-f", str(deployment / "compose.yaml"), "config", "--format", "json").stdout)
    service = compose["services"]["gateway"]
    assert service["init"] and service["read_only"] and service["user"] == "10001:10001"
    assert int(service["mem_limit"]) == 2147483648 and float(service["cpus"]) == 2
    assert int(service["pids_limit"]) == 128 and service["ports"][0]["host_ip"] == "127.0.0.1"
    assert next(v for v in service["volumes"] if v["target"] == "/archives")["read_only"]
    name = "coldctl-gateway-test-" + uuid.uuid4().hex[:12]
    volume = name + "-data"
    # Synthetic bearer grants exercise trusted mode without an external IdP.
    key = json.loads(docker("run", "--rm", image, "signing-key").stdout)["public_key"]
    docker("volume", "create", volume)
    config = f'''storage = "/archives"
state_dir = "/var/lib/coldctl-gateway"
[server]
listen = "0.0.0.0:8080"
[trust]
binding = "docker-test"
tenant = "test"
public_keys = ["{key}"]
[[users]]
name = "test"
token_env = "COLDCTL_ARCHIVE_TOKEN"
tenants = ["test"]
admin = true
[[users.grants]]
tenant = "test"
dataset = "test"
columns = ["id"]
'''
    common = ["--init", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
              "--memory=2g", "--memory-swap=2g", "--cpus=2", "--pids-limit=128",
              "--tmpfs", "/tmp:size=268435456,mode=1777,noexec,nosuid,nodev",
              "--mount", f"type=volume,src={volume},dst=/var/lib/coldctl-gateway,volume-subpath=state",
              "--mount", f"type=volume,src={volume},dst=/archives,volume-subpath=archives,readonly",
              "--mount", f"type=volume,src={volume},dst=/etc/coldctl,volume-subpath=config,readonly",
              "--mount", f"type=volume,src={volume},dst=/run/secrets,volume-subpath=secrets,readonly"]
    try:
        docker("run", "--rm", "--user=0", "--entrypoint=sh", "-v", volume + ":/fixture", image,
               "-c", 'mkdir -p /fixture/state /fixture/archives /fixture/config /fixture/secrets; '
               'printf "%s" "$1" > /fixture/config/gateway.toml; '
               'printf "%s" "docker-fixture-token-0123456789abcdef" > /fixture/secrets/COLDCTL_ARCHIVE_TOKEN; '
               'chown -R 10001:10001 /fixture; chmod 0400 /fixture/secrets/COLDCTL_ARCHIVE_TOKEN', "fixture", config)
        docker("run", "--rm", *common, image, "config", "check")
        docker("run", "--rm", *common, "--entrypoint=sh", image, "-c",
               'test "$(id -u)" = 10001 && ! touch /etc/forbidden && ! touch /archives/forbidden')
        for attempt in range(2):
            docker("run", "-d", "--name", name, *common, image)
            for _ in range(30):
                health = docker("exec", name, "curl", "-fsS", "http://127.0.0.1:8080/health", check=False)
                if health.returncode == 0:
                    break
                time.sleep(1)
            else:
                raise AssertionError(docker("logs", name).stdout)
            assert json.loads(health.stdout)["status"] == "healthy"
            docker("exec", name, "curl", "-fsS", "http://127.0.0.1:8080/ready")
            denied = docker("exec", name, "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                            "http://127.0.0.1:8080/api/datasets").stdout
            assert denied == "401", denied
            allowed = docker("exec", name, "curl", "-fsS", "-H",
                             "Authorization: Bearer docker-fixture-token-0123456789abcdef",
                             "http://127.0.0.1:8080/api/datasets").stdout
            assert json.loads(allowed) is not None
            docker("stop", "--time=30", name)
            state = json.loads(docker("inspect", name).stdout)[0]
            assert state["State"]["ExitCode"] == 0, docker("logs", name).stdout
            assert state["HostConfig"]["Memory"] == 2147483648
            assert state["HostConfig"]["NanoCpus"] == 2000000000
            assert not state["State"]["OOMKilled"]
            docker("rm", name)
        docker("run", "--rm", *common, "--entrypoint=sh", image, "-c",
               "test -s /var/lib/coldctl-gateway/catalog.sqlite")
        print("PASS: non-root/read-only image and archive, file secrets, trusted auth, health, durable catalog, two SIGTERM restarts")
    finally:
        docker("rm", "-f", name, check=False)
        docker("volume", "rm", volume, check=False)


if __name__ == "__main__":
    main()
