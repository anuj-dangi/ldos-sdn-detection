"""Thread-safe confidence-aware P4Runtime mitigation client for the Ryu IDS."""

import atexit
import os
import queue
import socket
import threading
import time


class P4Mitigator:
    """Install adaptive source-IP mitigation rules without blocking Ryu.

    Confidence bands:
      LOW    -> P4 meter drops only RED packets.
      MEDIUM -> P4 meter drops YELLOW and RED packets.
      HIGH   -> hard drop all packets from the source.
    """

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"

    # Must match p4/p4src/mitigate.p4.
    LEVEL_LOW = 1
    LEVEL_MEDIUM = 2
    LEVEL_HIGH = 3

    def __init__(self, logger, on_success=None):
        self.logger = logger
        self.on_success = on_success
        self.enabled = os.getenv("P4_MITIGATION_ENABLED", "1").lower() not in {
            "0", "false", "no"
        }
        self.grpc_addr = os.getenv("P4_GRPC_ADDR", "127.0.0.1:50051")
        self.device_id = int(os.getenv("P4_DEVICE_ID", "0"))

        # Confidence thresholds can be tuned without code changes.
        self.medium_threshold = float(os.getenv("P4_MEDIUM_CONFIDENCE", "0.90"))
        self.high_threshold = float(os.getenv("P4_HIGH_CONFIDENCE", "0.97"))

        # BMv2 meter rates in packets/sec, formatted as
        # committed_rate:burst peak_rate:burst.
        self.low_meter_rate = os.getenv("P4_LOW_METER_RATE", "800:1600 1200:2400")
        self.medium_meter_rate = os.getenv("P4_MEDIUM_METER_RATE", "300:600 600:1200")
        self.high_meter_rate = os.getenv("P4_HIGH_METER_RATE", "1:1 1:1")

        base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.p4info = os.getenv(
            "P4INFO_PATH", os.path.join(base, "p4", "build", "mitigate.p4info.txt")
        )
        self.pipeline = os.getenv(
            "P4_JSON_PATH", os.path.join(base, "p4", "build", "mitigate.json")
        )

        self._pending = set()
        self._installed = {}  # source_ip -> level
        self._meter_indexes = {}  # source_ip -> meter index
        self._next_meter_index = 1
        self._lock = threading.Lock()
        self._queue = queue.Queue()
        self._shell = None
        self._started = False
        self._static_forwarding_installed = False
        self._worker = threading.Thread(
            target=self._run, daemon=True, name="p4-mitigation"
        )
        if self.enabled:
            self._worker.start()
            self._queue.put("__connect__")
            atexit.register(self.close)

    def mitigate(self, source_ip, confidence):
        """Queue confidence-aware mitigation for source_ip. Returns immediately."""
        if not self.enabled:
            return False

        band, level = self._band_for_confidence(confidence)
        with self._lock:
            current_level = self._installed.get(source_ip, 0)
            if source_ip in self._pending or current_level >= level:
                return False
            self._pending.add(source_ip)
        self._queue.put((source_ip, confidence, band, level))
        return True

    def block(self, source_ip):
        """Compatibility wrapper: queue maximum-confidence mitigation."""
        return self.mitigate(source_ip, 1.0)

    def _band_for_confidence(self, confidence):
        if confidence >= self.high_threshold:
            return self.HIGH, self.LEVEL_HIGH
        if confidence >= self.medium_threshold:
            return self.MEDIUM, self.LEVEL_MEDIUM
        return self.LOW, self.LEVEL_LOW

    def _connect(self):
        if self._started:
            return
        if not os.path.isfile(self.p4info) or not os.path.isfile(self.pipeline):
            raise FileNotFoundError(
                "P4 artifacts missing; run p4/full_deploy.sh --compile first: "
                f"{self.p4info}, {self.pipeline}"
            )

        # Quick socket check before blocking on gRPC.
        host, port_str = self.grpc_addr.rsplit(":", 1)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2)
        try:
            sock.connect((host, int(port_str)))
            sock.close()
        except OSError as e:
            self.logger.warning(
                "P4Runtime not available at %s (BMv2 not running yet): %s",
                self.grpc_addr, e,
            )
            raise e

        # gRPC setup blocks — run in native thread via eventlet.tpool.
        from eventlet import tpool

        def _setup():
            import p4runtime_sh.shell as shell
            config = shell.FwdPipeConfig(self.p4info, self.pipeline)
            shell.setup(
                device_id=self.device_id,
                grpc_addr=self.grpc_addr,
                config=config,
            )
            return shell

        self._shell = tpool.execute(_setup)
        self._started = True
        self._static_forwarding_installed = False
        self._install_static_forwarding()
        self.logger.info("P4Runtime connected at %s", self.grpc_addr)

    def _install_static_forwarding(self):
        if self._static_forwarding_installed:
            return

        # The hybrid topology uses BMv2 port 1 toward h1 and port 2 toward OVS core.
        # We cannot insert 0.0.0.0/0 directly as an LPM entry because the P4Runtime spec
        # rejects LPM matches with prefix length 0 (don't care match).
        # Instead, we set the default action of the table to forward to port 2.

        # 1. Forward 10.0.0.1/32 to port 1
        entry = self._shell.TableEntry("MyIngress.ipv4_forward")(
            action="MyIngress.set_port"
        )
        entry.match["hdr.ipv4.dstAddr"] = "10.0.0.1/32"
        entry.action["port"] = "1"
        entry.insert()

        # 2. Modify default action of MyIngress.ipv4_forward to forward to port 2
        default_entry = self._shell.TableEntry("MyIngress.ipv4_forward")(
            action="MyIngress.set_port"
        )
        default_entry.action["port"] = "2"
        default_entry.is_default = True
        default_entry.modify()

        self._static_forwarding_installed = True
        self.logger.info("P4Runtime static forwarding installed")

    def _meter_index_for(self, source_ip):
        with self._lock:
            if source_ip not in self._meter_indexes:
                self._meter_indexes[source_ip] = self._next_meter_index
                self._next_meter_index += 1
            return self._meter_indexes[source_ip]

    def _meter_rate_for_level(self, level):
        if level == self.LEVEL_HIGH:
            return self.high_meter_rate
        if level == self.LEVEL_MEDIUM:
            return self.medium_meter_rate
        return self.low_meter_rate

    def _parse_meter_rate(self, rate):
        try:
            committed, peak = rate.split()
            cir, cburst = committed.split(":")
            pir, pburst = peak.split(":")
            return int(cir), int(cburst), int(pir), int(pburst)
        except ValueError as exc:
            raise ValueError(
                "Meter rate must be 'cir:cburst pir:pburst', got "
                f"{rate!r}"
            ) from exc

    def _configure_meter(self, meter_index, level):
        """Configure BMv2 indexed meter rates through P4Runtime."""
        cir, cburst, pir, pburst = self._parse_meter_rate(
            self._meter_rate_for_level(level)
        )
        meter = self._shell.MeterEntry("MyIngress.ldos_meter")
        meter.index = meter_index
        meter.cir = cir
        meter.cburst = cburst
        meter.pir = pir
        meter.pburst = pburst
        meter.modify()

    def _upsert_mitigation_entry(self, source_ip, level, meter_index):
        entry = self._shell.TableEntry("MyIngress.mitigation_table")(
            action="MyIngress.set_mitigation"
        )
        entry.match["hdr.ipv4.srcAddr"] = f"{source_ip}/32"
        entry.action["level"] = str(level)
        entry.action["meter_index"] = str(meter_index)

        if source_ip in self._installed:
            entry.modify()
        else:
            entry.insert()

    def _run(self):
        while True:
            item = self._queue.get()
            if item is None:
                self._queue.task_done()
                return
            if item == "__connect__":
                try:
                    self._connect()
                except BaseException as exc:
                    self.logger.warning("P4Runtime initial connect failed: %s", exc)
                    time.sleep(2)
                    self._queue.put("__connect__")
                finally:
                    self._queue.task_done()
                continue

            source_ip, confidence, band, level = item
            try:
                self._connect()
                meter_index = self._meter_index_for(source_ip)
                self._configure_meter(meter_index, level)
                self._upsert_mitigation_entry(source_ip, level, meter_index)

                with self._lock:
                    self._installed[source_ip] = level

                self.logger.warning(
                    "P4 ADAPTIVE MITIGATION INSTALLED: ip=%s band=%s "
                    "confidence=%.4f level=%s meter=%s",
                    source_ip,
                    band,
                    confidence,
                    level,
                    meter_index,
                )
                if self.on_success:
                    self.on_success(source_ip, band, confidence)
            except Exception as exc:
                self.logger.error(
                    "P4Runtime adaptive mitigation failed for %s: %s", source_ip, exc
                )
                if self._started and self._shell:
                    try:
                        self._shell.teardown()
                    except Exception:
                        pass
                    self._started = False
                    self._static_forwarding_installed = False
                    self._shell = None
            finally:
                with self._lock:
                    self._pending.discard(source_ip)
                self._queue.task_done()

    def close(self):
        if self._started and self._shell:
            try:
                self._shell.teardown()
            except Exception:
                pass
            self._started = False
            self._static_forwarding_installed = False
            self._shell = None
