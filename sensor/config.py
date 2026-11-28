"""All tunable limits live here. Values are starting points from project_explained.md."""
from dataclasses import dataclass, asdict, field


@dataclass
class RuleConfig:
    # Connection burst: more than `burst_limit` connection attempts in `burst_window` seconds
    burst_limit: int = 50
    burst_window: float = 10.0
    # Repeated failed connections: more than `fail_limit` failures in `fail_window` seconds
    fail_limit: int = 10
    fail_window: float = 60.0
    # High traffic volume: more than `volume_limit` bytes/s for `volume_seconds` seconds in a row
    volume_limit: float = 1_000_000.0
    volume_seconds: int = 5


@dataclass
class StatConfig:
    # Flag a value more than `k` standard deviations above the learned mean
    k: float = 3.0
    # Features are summed over a short rolling window to smooth per-second noise
    window: int = 5
    # "log": statistics on log(1 + x), suited to heavy-tailed counts and byte totals
    # "linear": statistics on the raw values (kept for comparison)
    transform: str = "log"
    # Standard deviation floors stop "never seen before" values from dividing by zero.
    # Linear floors are in the feature's own units; the log floor is in log units.
    std_floor_attempts: float = 1.0
    std_floor_failures: float = 1.0
    std_floor_bytes: float = 50_000.0
    std_floor_log: float = 0.5
    # Each known host is compared with its OWN learned normal (a server and a laptop behave
    # very differently). Hosts with too few training samples use the whole-network baseline.
    per_host: bool = True
    min_host_samples: int = 30


@dataclass
class HealthConfig:
    window: float = 5.0            # seconds per health sample
    min_segments: int = 30         # data segments needed before we diagnose
    min_active: float = 0.5        # ...and the transfer must be sending for at least half the window
    min_rtt_samples: int = 5
    loss_high: float = 0.02        # > 2 % retransmitted segments
    rtt_high_ms: float = 60.0      # median RTT above this = high delay
    jitter_high_ms: float = 15.0   # mean RTT variation above this = unstable
    low_goodput_mbps: float = 8.0  # below this = low speed


@dataclass
class SensorConfig:
    syn_timeout: float = 3.0       # SYN with no reply after this = failed attempt
    tcp_idle: float = 120.0
    udp_idle: float = 60.0
    closed_linger: float = 10.0
    packets_per_flow: int = 100    # packet headers kept per flow for the Flows page
    evidence_cap: int = 300        # evidence packets kept per alert
    clear_quiet: float = 0.0       # an alert clears as soon as its condition is false
    reopen_gap: float = 10.0       # re-trigger within this many seconds re-opens the same alert
    rules: RuleConfig = field(default_factory=RuleConfig)
    stat: StatConfig = field(default_factory=StatConfig)
    health: HealthConfig = field(default_factory=HealthConfig)

    def to_dict(self):
        return asdict(self)

    @classmethod
    def from_dict(cls, d):
        d = dict(d or {})
        cfg = cls()
        for k, v in d.items():
            if k == "rules":
                cfg.rules = RuleConfig(**{**asdict(cfg.rules), **v})
            elif k == "stat":
                cfg.stat = StatConfig(**{**asdict(cfg.stat), **v})
            elif k == "health":
                cfg.health = HealthConfig(**{**asdict(cfg.health), **v})
            elif hasattr(cfg, k):
                setattr(cfg, k, v)
        return cfg
