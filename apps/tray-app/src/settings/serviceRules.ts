import type { ProxyConfig, ProxyPeer } from '../shared/api-types';

type Network = { address: number; prefix: number };

function network(value: string): Network | null {
  const [ip, bits = '32', ...rest] = value.split('/');
  if (!ip || rest.length || !/^(0|[1-9]\d?)$/.test(bits) || Number(bits) > 32) return null;
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let address = 0;
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part) || Number(part) > 255) return null;
    address = address * 256 + Number(part);
  }
  return { address, prefix: Number(bits) };
}

function contains(range: Network, address: number): boolean {
  const mask = range.prefix === 0 ? 0 : 0xffffffff << (32 - range.prefix);
  return (address & mask) === (range.address & mask);
}

export function validIpOrCidr(value: string): boolean {
  return network(value) !== null;
}

/** Ordinary published services only. The hub already filters proxy directory entries. */
export function ipAllowed(allowIps: string[] | undefined, clientIp: string | undefined): boolean {
  if (!allowIps?.length) return true;
  const ip = clientIp && network(clientIp);
  if (!ip || ip.prefix !== 32) return false;
  return allowIps.some((entry) => {
    const range = network(entry.trim());
    return range && contains(range, ip.address);
  });
}

/** Proxies require canonical subnets (no host bits) within the mesh segment. */
export function sourceIssue(entry: string, scope: string | null) {
  const range = network(entry);
  if (!range || range.address % (2 ** (32 - range.prefix)) !== 0) return 'invalidSource';
  const segment = scope && network(scope);
  if (segment && (segment.prefix > range.prefix || !contains(segment, range.address))) return 'outsideScope';
  return null;
}

/** A /32 pins an identity just like a bare IP; shorter prefixes never do. */
export function exactIp(entry: string): string | null {
  const ip = entry.replace(/\/32$/, '');
  return ip.includes('/') ? null : ip;
}

type Access = Pick<ProxyConfig, 'allow_ips' | 'bindings'>;

export function bindingIssue(access: Access, ip: string, peer: ProxyPeer | undefined) {
  const id = access.bindings[ip];
  if (!id) return 'unbound';
  if (peer && id !== peer.device_id) return 'reassigned';
  return null; // Absent peers retain the saved identity, never the next occupant of the IP.
}

export function removeSource(access: Access, entry: string): Access {
  const ip = exactIp(entry);
  const bindings = { ...access.bindings };
  if (ip) delete bindings[ip];
  return { bindings, allow_ips: access.allow_ips.filter((s) => ip ? exactIp(s) !== ip : s !== entry) };
}

/** Called only by a deliberate selection, never by polling or saving. */
export function selectPeer(access: Access, peer: ProxyPeer): Access {
  const ip = peer.virtual_ipv4;
  const next = removeSource(access, ip);
  next.allow_ips.push(ip);
  next.bindings[ip] = peer.device_id;
  return next;
}

/** Manual entry is an explicit Add action. An old grant can only change owner
 * via the new owner's checkbox, even if someone pastes the same address. */
export function addSources(access: Access, input: string, peers: Map<string, ProxyPeer>, scope: string | null) {
  let next = access;
  for (const entry of input.split(/[,，\s]+/).filter(Boolean)) {
    const issue = sourceIssue(entry, scope);
    if (issue) return { error: issue, entry } as const;
    const ip = exactIp(entry);
    if (ip) {
      const peer = peers.get(ip);
      if (!peer?.device_id) return { error: 'noPeer', entry } as const;
      if (next.allow_ips.some((source) => exactIp(source) === ip)) {
        const conflict = bindingIssue(next, ip, peer);
        if (conflict) return { error: conflict, entry } as const;
      } else {
        next = selectPeer(next, peer);
      }
    } else if (!next.allow_ips.includes(entry)) {
      next = { ...next, allow_ips: [...next.allow_ips, entry] };
    }
    if (next.allow_ips.length > 256) return { error: 'tooMany', entry } as const;
  }
  return { access: next } as const;
}

export function validTarget(kind: ProxyConfig['kind'], target: string): boolean {
  if (new TextEncoder().encode(target).length > 512) return false;
  if (kind === 'http') {
    // Check the original string too: URL normalizes paths such as /a/.. to /.
    if (!/^https?:\/\/[^\s/@?#\\]+\/?$/i.test(target)) return false;
    try { return new URL(target).port !== '0'; } catch { return false; }
  }
  const port = /^(?:[^\s:/@?#\\]+|\[[\da-f:.]+\]):(\d+)$/i.exec(target)?.[1];
  return !!port && Number(port) > 0 && Number(port) <= 65535;
}
