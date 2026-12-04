/**
 * Sender networks: an address (`10.20.0.1`) or a network in CIDR form (`10.20.0.0/24`,
 * `2001:db8::/32`). A socket's peer address is compared as Node reports it, after turning
 * an IPv4-mapped IPv6 address (`::ffff:10.20.0.1`, what a dual-stack listener reports for
 * IPv4 clients) back into IPv4.
 */
import ipaddr from 'ipaddr.js';

export interface Network {
  /** As written in the configuration, for logs. */
  text: string;
  kind: 'ipv4' | 'ipv6';
  address: ipaddr.IPv4 | ipaddr.IPv6;
  prefix: number;
}

/** A network or a single address, or undefined when the text is neither. */
export function parseNetwork(text: string): Network | undefined {
  const trimmed = text.trim();
  if (trimmed.length === 0 || trimmed.length > 64) return undefined;
  try {
    if (trimmed.includes('/')) {
      const [address, prefix] = ipaddr.parseCIDR(trimmed);
      return { text: trimmed, kind: address.kind(), address, prefix };
    }
    if (!ipaddr.isValid(trimmed)) return undefined;
    const address = normalize(ipaddr.parse(trimmed));
    return {
      text: trimmed,
      kind: address.kind(),
      address,
      prefix: address.kind() === 'ipv4' ? 32 : 128,
    };
  } catch {
    return undefined;
  }
}

function normalize(address: ipaddr.IPv4 | ipaddr.IPv6): ipaddr.IPv4 | ipaddr.IPv6 {
  return address.kind() === 'ipv6' && (address as ipaddr.IPv6).isIPv4MappedAddress()
    ? (address as ipaddr.IPv6).toIPv4Address()
    : address;
}

/** The peer address as the collector records it: IPv4 when it is IPv4-mapped. */
export function normalizePeer(raw: string | undefined): string | undefined {
  if (raw === undefined || !ipaddr.isValid(raw)) return undefined;
  const address = normalize(ipaddr.parse(raw));
  return address.kind() === 'ipv6'
    ? (address as ipaddr.IPv6).toRFC5952String()
    : address.toString();
}

export function contains(network: Network, peer: string): boolean {
  if (!ipaddr.isValid(peer)) return false;
  const address = normalize(ipaddr.parse(peer));
  if (address.kind() !== network.kind) return false;
  return address.kind() === 'ipv4'
    ? (address as ipaddr.IPv4).match(network.address, network.prefix)
    : (address as ipaddr.IPv6).match(network.address, network.prefix);
}

/** Whether any of the networks contains the peer. */
export function allowed(networks: readonly Network[], peer: string): boolean {
  return networks.some((network) => contains(network, peer));
}
