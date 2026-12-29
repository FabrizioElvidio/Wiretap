// The backend stores cumulative counters per protocol. Draw one spoke per
// peer and preserve the original protocol records for details and export.
// FR: Un lien par pair, sans modifier les compteurs par protocole.
export function groupEdges(edges) {
  const groups = new Map()
  for (const e of Object.values(edges)) {
    const source = e.source?.id ?? e.source
    const target = e.target?.id ?? e.target
    if (!source || !target || source === target) continue
    const id = JSON.stringify([source, target])
    const label = e.protocol || e.label || ''
    const old = groups.get(id)
    if (!old) {
      groups.set(id, {id, source, target, label, bytes:e.bytes || 0,
        color:e.color, dashed:!!e.dashed, records:[e]})
    } else {
      old.records.push(e)
      old.bytes += e.bytes || 0
      old.dashed &&= !!e.dashed
      old.label = [...new Set(old.records.map(r => r.protocol || r.label).filter(Boolean))].join(' · ')
    }
  }
  return Object.fromEntries(groups)
}

// Draw recent activity only. A cumulative edge has no packet direction.
// FR: Seuls les paquets récents indiquent le sens du trafic.
export const LIFE = 1400
export function activity(packets, now) {
  const peers = new Map()
  for (const p of packets) {
    if (!(now - p.seenAt < LIFE) || !['out','in'].includes(p.direction)) continue
    const ip = p.direction === 'out' ? p.dst : p.src
    if (!ip) continue
    if (!peers.has(ip)) peers.set(ip, {})
    peers.get(ip)[p.direction] ??= p.seenAt
  }
  return peers
}

// Two paths for the whole layer. Bound the work even at high packet rates.
// Offset opposite directions and skip colliding chevrons in screen space.
// FR: Limiter les flèches et éviter les superpositions à l’écran.
export function arrows(peers, geometry, now, zoom, reduced) {
  const paths = {out:'', in:''}
  const used = []
  for (const [ip, times] of peers) {
    const edge = geometry.get(ip)
    if (!edge) continue
    const {source:a, target:b} = edge
    const ax = a.drawX ?? a.x, ay = a.drawY ?? a.y
    const bx = b.drawX ?? b.x, by = b.drawY ?? b.y
    const len = Math.hypot(bx-ax, by-ay)
    const start = Math.max(34, len * 0.32)
    const span = len - start - 28
    if (!(span * zoom > 16)) continue
    const ux = (bx-ax)/len, uy = (by-ay)/len
    const size = 5 / zoom
    for (const dir of ['out','in']) {
      const age = now - times[dir]
      if (!(age < LIFE)) continue
      const sign = dir === 'out' ? 1 : -1
      const t = reduced ? 0.65 : 0.5 + sign * (((now + edge.phase) % 1150) / 1150 - 0.5)
      const distance = start + span*t
      const offset = times.in != null && times.out != null ? sign * size * 1.4 : 0
      const x = ax + ux*distance - uy*offset, y = ay + uy*distance + ux*offset
      if (used.some(([px,py]) => (px-x)**2 + (py-y)**2 < 6.25*size*size)) continue
      used.push([x,y])
      const dx = ux*size*sign, dy = uy*size*sign
      paths[dir] += 'M' + (x-dx-dy) + ',' + (y-dy+dx) + 'L' + (x+dx) + ',' + (y+dy)
        + 'L' + (x-dx+dy) + ',' + (y-dy-dx)
      if (used.length >= 32) return paths
    }
  }
  return paths
}
