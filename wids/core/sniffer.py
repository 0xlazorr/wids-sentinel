from typing import Callable, Optional
import os

from scapy.all import sniff, PcapReader

from wids.core.parser import FrameParser
from wids.core.models import ParsedFrame, SnifferState, SNIFFER_TRANSITIONS


class PacketSource:
    def __init__(
        self,
        interface: Optional[str] = None,
        pcap_file: Optional[str] = None,
        bpf_filter: Optional[str] = None,
        packet_callback: Optional[Callable[[ParsedFrame], None]] = None,
    ):
        self.interface = interface
        self.pcap_file = pcap_file
        self.bpf_filter = bpf_filter or "type mgt"
        self.callback = packet_callback
        self.state: SnifferState = SnifferState.IDLE
        self.packets_processed = 0

    @property
    def running(self) -> bool:
        return self.state == SnifferState.RUNNING

    def _transition(self, new_state: SnifferState) -> None:
        allowed = SNIFFER_TRANSITIONS.get(self.state, frozenset())
        if new_state not in allowed:
            raise RuntimeError(f"Invalid sniffer state transition: {self.state.value} -> {new_state.value}")
        self.state = new_state

    def start(self, count: int = 0) -> None:
        """Start capturing packets."""
        if count < 0:
            raise ValueError("Packet count must be non-negative.")
        if not self.pcap_file and not self.interface:
            raise ValueError("Either an interface or a pcap_file must be specified.")

        self._transition(SnifferState.RUNNING)
        self.packets_processed = 0

        try:
            if self.pcap_file:
                self._read_pcap(count)
            elif self.interface:
                self._sniff_live(count)
        finally:
            if self.state != SnifferState.STOPPED:
                self._transition(SnifferState.STOPPED)

    def stop(self) -> None:
        """Stop packet processing."""
        if self.state != SnifferState.STOPPED:
            self._transition(SnifferState.STOPPED)

    def _handle_packet(self, raw_pkt) -> None:
        """Process an individual raw Scapy packet safely."""
        if not self.running:
            return

        try:
            self.packets_processed += 1
            parsed = FrameParser.parse(raw_pkt)
            if parsed and self.callback:
                self.callback(parsed)
        except Exception:
            # Safely drop malformed/fuzzed frames without crashing capture loop
            pass

    def _read_pcap(self, max_count: int = 0) -> None:
        """Read and replay packets from an offline PCAP/PCAPNG file."""
        if not os.path.exists(self.pcap_file):
            raise FileNotFoundError(f"PCAP file not found: {self.pcap_file}")

        with PcapReader(self.pcap_file) as reader:
            for pkt in reader:
                if not self.running:
                    break
                self._handle_packet(pkt)
                if max_count and self.packets_processed >= max_count:
                    break

    def _sniff_live(self, count: int = 0) -> None:
        """Sniff packets from a live network interface."""
        try:
            sniff(
                iface=self.interface,
                filter=self.bpf_filter,
                prn=self._handle_packet,
                count=count,
                store=False,
                stop_filter=lambda _: not self.running,
            )
        except PermissionError:
            raise PermissionError(
                f"Permission denied on interface '{self.interface}'. "
                "Raw packet capture requires root/sudo privileges (or CAP_NET_RAW / CAP_NET_ADMIN capabilities)."
            )
        except Exception as e:
            raise RuntimeError(f"Error during packet capture on interface '{self.interface}': {e}")
