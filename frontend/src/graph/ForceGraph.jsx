/**
 * Wiretap — D3 force-directed graph view.
 *
 * EN: The main visualization. Every remote host and LAN device is a node,
 *     every connection an edge anchored on the central "local" node.
 *
 *     PERFORMANCE (the big fix): the simulation is ONLY rebuilt when the
 *     graph *structure* changes — i.e. the SET of node ids or edge ids. On a
 *     busy link the old code rebuilt the whole sim once per WebSocket packet
 *     because `nodes`/`edges` were new objects every render. Now a
 *     `structKey` string (ids in layout order) gates the rebuild effect, and a second
 *     lightweight effect updates the volatile visuals — edge width, tooltips,
 *     alert rings — by mutating the existing D3 selections in place.
 *     Node positions live in `posCache`, so rebuilds keep the layout stable.
 *
 * FR: La visualisation principale. Chaque hôte distant et appareil LAN est un
 *     nœud, chaque connexion une arête ancrée sur le nœud central « local ».
 *
 *     PERFORMANCE (la grosse correction) : la simulation n'est reconstruite
 *     QUE quand la *structure* du graphe change — c.-à-d. l'ENSEMBLE des ids
 *     de nœuds ou d'arêtes. Sur un lien actif, l'ancien code reconstruisait
 *     toute la sim à chaque paquet WebSocket car `nodes`/`edges` étaient de
 *     nouveaux objets à chaque rendu. Désormais une `structKey` (ids triés)
 *     pilote l'effet de reconstruction, et un second effet léger met à jour
 *     les visuels volatils — largeur des arêtes, infobulles, anneaux d'alerte
 *     — en mutant les sélections D3 existantes sur place.
 *     Les positions des nœuds vivent dans `posCache` : les reconstructions
 *     gardent une mise en page stable.
 */
import { activity, arrows, groupEdges, LIFE } from './flows'
import { useEffect, useMemo, useRef, useState } from 'react'
import './graph.css'
import * as d3 from 'd3'
import { nodeIconURI } from './icons'
import { useT } from '../i18n'

/** EN: Edge stroke width scales with logged traffic volume.
 *  FR: La largeur d'arête suit le volume de trafic en échelle log. */
const edgeWidth = d => d.dashed ? 1 : Math.min(1 + 0.35 * Math.log1p((d.bytes || 0) / 1024), 2.8)

/** EN: Native tooltip text for a node datum. / FR: Texte d'infobulle native d'un nœud. */
const nodeTitle = (d, disp) =>
  [disp(d), d.vendor, d.mac, d.country, d.org, `${d.packets || 0} pkts`]
    .filter(Boolean).join('\n')

/** EN: Truncated label under a node. / FR: Étiquette tronquée sous un nœud. */
const nodeLabel = (d, disp) => {
  const label = disp(d) || ''
  return label.length > 20 ? label.slice(0, 18) + '…' : label
}

const radius = d => d.id === 'local' ? 22 : d.category === 'lan_device' ? 18 : 13

// EN: WIRETAP_LOCAL_DELIMITER setting validator — CSS color names, #rgb,
//     #rrggbb, rgb()/rgba() only. Anything else falls back to the default
//     orange so a malformed value can never inject markup or attributes.
// FR: Validateur du réglage WIRETAP_LOCAL_DELIMITER : noms de couleurs CSS,
//     #rgb, #rrggbb, rgb()/rgba() uniquement. Tout le reste retombe sur
//     l'orange par défaut pour qu'une valeur malformée ne puisse jamais
//     injecter de balise ou d'attribut.
const DELIM_RE = /^(#[0-9a-fA-F]{3,8}|[a-zA-Z]{2,20}|rgba?\(\s*[0-9]{1,3}\s*,\s*[0-9]{1,3}\s*,\s*[0-9]{1,3}\s*(,\s*[0-9.]{1,4}\s*)?\))$/
const delimColor = v => (typeof v === 'string' && DELIM_RE.test(v.trim())) ? v.trim() : '#f97316'

export default function ForceGraph({ motion = true, nodes, edges: rawEdges, packets, lanDevices, alertedNodes = new Set(), onNodeClick, localDelimiter = '' }) {
  const edges = useMemo(() => groupEdges(rawEdges), [rawEdges])
  const [dimensions, resize] = useState('')
  const geometry = useRef(new Map())
  const flow = useRef(null)
  const overlay = useRef(null)
  const paint = useRef(null)
  const zoomRef = useRef(null)
  const interacted = useRef(false)
  const dense = Object.keys(nodes).length + Object.keys(lanDevices).length > 100
  const svgRef   = useRef(null)
  const gRef     = useRef(null)   // EN: root <g> (zoom target) / FR: <g> racine (cible du zoom)
  const perimG   = useRef(null)   // EN: <g> layer for the LAN perimeter ring / FR: calque <g> du périmètre LAN
  const delimRef = useRef('#f97316')  // EN: LAN ring color, live-updatable / FR: couleur de l'anneau LAN, modifiable à chaud
  const linkG    = useRef(null)   // EN: <g> layer for edges / FR: calque <g> des arêtes
  const labelG   = useRef(null)   // EN: <g> layer for edge labels / FR: calque <g> des étiquettes d'arêtes
  const nodeG    = useRef(null)   // EN: <g> layer for nodes / FR: calque <g> des nœuds
  const simRef   = useRef(null)   // EN: the ONE persistent simulation / FR: LA simulation persistante unique
  const nodeSel  = useRef(null)   // EN: d3 selection of node <g>s / FR: sélection d3 des <g> nœuds
  const linkSel  = useRef(null)   // EN: d3 selection of edge <line>s / FR: sélection d3 des <line> arêtes
  const labelSel = useRef(null)   // EN: d3 selection of edge <text>s / FR: sélection d3 des <text> arêtes
  const floatPaint = useRef(null) // EN: drift painter shared with rebuilds / FR: peintre de dérive partagé avec les reconstructions
  const posCache = useRef(Object.create(null))     // EN: { id: {x,y,fx,fy} } / FR: positions persistées
  const zoomTf   = useRef(null)   // EN: last user pan/zoom transform / FR: dernière transformation pan/zoom
  const dataRef  = useRef({ nodes: {}, edges: {}, lanDevices: {} })
  const clickRef = useRef(null)   // EN: latest onNodeClick / FR: dernier onNodeClick

  const { t } = useT()
  // EN: Display name — `label_key` resolves through i18n (e.g. the "local"
  //     node shows "This Device"/"Cet appareil"), then label, then IP.
  // FR: Nom d'affichage — `label_key` passe par l'i18n (ex. le nœud « local »
  //     affiche « This Device »/« Cet appareil »), puis label, puis l'IP.
  const displayName = d => d.label || (d.label_key ? t(d.label_key) : null) || d.ip
  const displayNameRef = useRef(displayName)
  displayNameRef.current = displayName
  const tRef = useRef(t)
  tRef.current = t

  // EN: Always-latest data for effects that don't rebuild the sim.
  // FR: Données toujours à jour pour les effets qui ne reconstruisent pas la sim.
  dataRef.current = { nodes, edges, lanDevices }

  // EN: Repaint the LAN ring in place when the delimiter color arrives or
  //     changes — no full rebuild needed for a cosmetic switch.
  // FR: Repeindre l'anneau LAN sur place quand la couleur de délimitation
  //     arrive ou change : pas de reconstruction complète pour un
  //     changement cosmétique.
  useEffect(() => {
    delimRef.current = delimColor(localDelimiter)
    const c = delimRef.current
    perimG.current?.select('circle')
      ?.style('fill', c).style('stroke', c)
    perimG.current?.select('text')
      ?.style('fill', c)
  }, [localDelimiter])
  clickRef.current = onNodeClick

  /**
   * EN: Structure signature — node and endpoint IDs in layout order. The sim is
   *     rebuilt only when THIS string changes, no matter how often the
   *     byte/packet counters churn.
   * FR: Signature de structure — identifiants dans l’ordre du graphe. La
   *     sim n'est reconstruite que quand CETTE chaîne change, peu importe la
   *     fréquence des changements de compteurs d'octets/paquets.
   */
  const structKey = useMemo(() => {
    const nids = [...Object.keys(nodes), ...Object.keys(lanDevices)]
    const eids = Object.keys(edges)
    return JSON.stringify([nids, eids])
  }, [nodes, edges, lanDevices])

  // ── One-time scene setup — svg layers, zoom, defs. Never re-runs, so the
  //    user's pan/zoom is bound once and never touched by data updates.
  // ── Mise en place unique — calques svg, zoom, defs. Ne rejoue jamais, le
  //    pan/zoom de l'utilisateur est lié une fois et jamais touché ensuite.
  useEffect(() => {
    const svg = d3.select(svgRef.current)
    svg.selectAll('*').remove()

    const zoom = d3.zoom().scaleExtent([0.15, 6]).on('zoom', e => {
      if (e.sourceEvent) interacted.current = true
      svg.classed("zoomed", e.transform.k >= 1.25)
      zoomTf.current = e.transform
      d3.select(overlay.current).attr("transform", e.transform)
      if (gRef.current) gRef.current.attr('transform', e.transform)
    })
    zoomRef.current = zoom
    svg.call(zoom)
    // EN: Kill the default double-click→zoom-in — during a busy graph a
    //     stray dblclick feels like the app zooming by itself.
    // FR: Désactiver le double-clic→zoom par défaut — sur un graphe actif
    //     un dblclick perdu donne l'impression d'un zoom automatique.
    svg.on('dblclick.zoom', null)

    const observer = new ResizeObserver(([entry]) => {
      const { width, height } = entry.contentRect
      if (width && height) resize(Math.round(width) + 'x' + Math.round(height))
    })
    observer.observe(svgRef.current)
    const g = svg.append('g')
    gRef.current    = g
    perimG.current  = g.append('g')   // EN: under edges & nodes / FR: sous les arêtes et les nœuds
    linkG.current   = g.append('g')
    labelG.current  = g.append('g')
    flow.current = d3.select(overlay.current)
      .selectAll('path').data(['out','in']).join('path').attr('data-direction', d => d)
      .attr('fill','none').attr('stroke-linecap','round').attr('stroke-linejoin','round')
      .attr('stroke', d => d === 'out' ? '#16a34a' : '#3287f7')
      .attr('stroke-width', 2.4).attr('vector-effect','non-scaling-stroke')
    nodeG.current   = g.append('g')

    // EN: Reapply the saved transform — fires the handler, so it must run
    //     after g exists. / FR: Réappliquer la transformée — déclenche le
    //     handler, donc après l'existence de g.
    if (zoomTf.current) svg.call(zoom.transform, zoomTf.current)

    return () => {
      observer.disconnect()
      simRef.current?.stop()
      svg.selectAll('*').remove()
      svg.on('.zoom', null)
      gRef.current = null
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  // ── Structural update — INCREMENTAL keyed joins, no wipe, no re-zoom ─────
  // ── Mise à jour structurelle — jointures incrémentales par clé, sans
  //    effacer le SVG ni re-lier le zoom ────────────────────────────────────
  useEffect(() => {
    // EN: Defer to the next frame — consecutive WS updates within one frame
    //     coalesce into a single layout pass instead of one join+ticks each.
    // FR: Reporter à la frame suivante — les mises à jour WS consécutives
    //     dans une même frame fusionnent en un seul passage de layout au
    //     lieu d'une jointure+ticks chacune.
    const raf = requestAnimationFrame(() => {
    const g = gRef.current
    if (!g) return

    const available = svgRef.current.clientWidth
    const width = available > 780 ? available - 184 : available
    const height = svgRef.current.clientHeight

    // D3 mutates coordinates and endpoints. Keep React state immutable.
    // D3 modifie les coordonnées et les liens. Préserver les données React.
    if (!width || !height) return
    const {nodes, edges, lanDevices} = dataRef.current
    const allNodes = Object.values({...nodes, ...lanDevices}).map(n => ({ ...n }))
    const nodeIds = new Set(allNodes.map(n => n.id))
    // EN: D3 may have already replaced source/target with node objects —
    //     normalize both shapes before filtering.
    // FR: D3 peut avoir déjà remplacé source/target par des objets nœud —
    //     normaliser les deux formes avant de filtrer.
    const allEdges = Object.values(edges).filter(e => {
      const src = typeof e.source === 'object' ? e.source.id : e.source
      const tgt = typeof e.target === 'object' ? e.target.id : e.target
      return nodeIds.has(src) && nodeIds.has(tgt)
    }).map(e => ({ ...e, source: e.source?.id ?? e.source, target: e.target?.id ?? e.target }))

    // EN: Concentric-ring layout — the mental model IS a star: "me" at the
    //     center, my LAN devices on an inner orbit, internet hosts on an
    //     outer orbit. forceRadial does the heavy lifting; charge spreads
    //     nodes around each ring so labels (≈90 px wide) never stack.
    // FR: Layout en anneaux concentriques — le modèle mental EST une étoile :
    //     « moi » au centre, mes appareils LAN sur une orbite interne, les
    //     hôtes internet sur une orbite externe. forceRadial fait le gros du
    //     travail ; la charge répartit les nœuds sur chaque anneau pour que
    //     les étiquettes (~90 px) ne s'empilent jamais.
    // EN: Adaptive inner ring — the LAN orbit grows with the device count so
    //     every device keeps ~95 px of arc (room for bubble + label). A
    //     school with 30 machines gets a big perimeter instead of a pile-up.
    //     The outer ring moves out with it to keep clear separation.
    // FR: Anneau interne adaptatif — l'orbite LAN grandit avec le nombre
    //     d'appareils pour que chacun garde ~95 px d'arc (bulle + étiquette).
    //     Une école avec 30 machines obtient un grand périmètre plutôt qu'un
    //     empilement. L'anneau externe recule avec lui pour garder la
    //     séparation nette.
    const lanCount = allNodes.filter(n => n.category === 'lan_device').length
    const LAN_SPACING = 95   // EN: arc px per LAN device / FR: px d'arc par appareil LAN
    const ringInner = Math.max(
      Math.min(width, height) * 0.20,
      (lanCount * LAN_SPACING) / (2 * Math.PI)
    )
    const ringOuter = Math.max(Math.min(width, height) * 0.44, ringInner + Math.min(width, height) * 0.24)
    const ringOf = d =>
      d.id === 'local' ? 0
      : d.category === 'lan_device' ? ringInner
      : ringOuter

    // EN: Restore cached positions — pinned nodes won't move at all.
    //     NEW nodes spawn ON their ring (random angle) instead of exploding
    //     out from the center — a center-burst + reheat reads as a "zoom".
    //     newCount gates the convergence loop below: with zero arrivals the
    //     layout cannot change, so burning 300 sim ticks would be pure waste.
    // FR: Restaurer les positions en cache — les nœuds épinglés ne bougent
    //     pas. Les NOUVEAUX nœuds apparaissent SUR leur anneau (angle
    //     aléatoire) au lieu d'exploser depuis le centre. newCount pilote la
    //     boucle de convergence : zéro arrivée = mise en page identique,
    //     brûler 300 ticks de sim serait du pur gaspillage.
    // Dense graphs use bounded-cost concentric placement. Preserve manual moves.
    // Disposition concentrique à coût borné pour les grands graphes.
    let external = 0, lan = 0, extent = ringInner
    let newCount = 0
    allNodes.forEach(n => {
      let c = posCache.current[n.id]
      if (n.id === 'local') {
        n.x = n.fx = width / 2
        n.y = n.fy = height / 2
        return
      }
      if (c && c.dimensions !== dimensions && !c.moved) c = null
      // EN: A cached position that ended up INSIDE the LAN perimeter for an
      //     external host is a layout bug — evict it so the node respawns
      //     on its proper outer ring instead of squatting in the local zone.
      // FR: Une position en cache tombée DANS le périmètre LAN pour un hôte
      //     externe est un bug de mise en page — on l'évince pour que le
      //     nœud réapparaisse sur son anneau externe au lieu de squatter
      //     la zone locale.
      if (dense) {
        const internal = n.category === 'lan_device'
        const i = internal ? lan++ : n.id === 'local' ? 0 : external++
        const r = internal ? ringInner : n.id === 'local' ? 0 : Math.sqrt(ringOuter ** 2 + i * 3200)
        const a = internal ? 2 * Math.PI * i / Math.max(1, lanCount) : i * 2.39996323
        extent = Math.max(extent, r)
        n.x = c?.moved ? c.x : width / 2 + Math.cos(a) * r
        n.y = c?.moved ? c.y : height / 2 + Math.sin(a) * r
        n.fx = n.x; n.fy = n.y
        return
      }
      if (c?.dense && !c.moved) c = null
      if (c && n.id !== 'local') {
        const dx = c.x - width / 2, dy = c.y - height / 2
        const dist = Math.hypot(dx, dy)
        if (n.category === 'lan_device') {
          // EN: ring moved (device count changed) → re-settle on the new orbit.
          // FR: l'anneau a bougé (le nombre d'appareils a changé) → se replacer.
          if (Math.abs(dist - ringInner) > 40) c = null
        } else if (dist < ringOuter - 60) {
          c = null
        }
      }
      if (c) { n.x = c.x; n.y = c.y; n.fx = c.fx; n.fy = c.fy }
      else {
        newCount++
        const a = (external++ + 1) * 2.39996323
        const r = ringOf(n)
        n.x = width / 2 + Math.cos(a) * r
        n.y = height / 2 + Math.sin(a) * r
      }
    })

    // EN: ONE persistent simulation — swap node/edge sets in place.
    // FR: UNE simulation persistante — on remplace nœuds/arêtes sur place.
    if (!simRef.current) {
      simRef.current = d3.forceSimulation()
        .alphaDecay(0.04)              // EN: settle ~2× faster / FR: stabilisation ~2× plus rapide
        .velocityDecay(0.55)           // EN: more friction, less overshoot / FR: plus de friction, moins de dépassement
    }
    const sim = simRef.current
    sim.force("link", null).nodes(allNodes)
    // EN: Link distances must sit AT/ABOVE the outer ring — shorter edges
    //     overpower the radial force at equilibrium and drag external hosts
    //     inside the LAN perimeter.
    // FR: Les distances de lien doivent être À/AU-DESSUS de l'anneau externe —
    //     des arêtes plus courtes battent la force radiale à l'équilibre et
    //     traînent les hôtes externes dans le périmètre LAN.
    sim.force('link', d3.forceLink(allEdges).id(d => d.id).distance(d => d.dashed ? 170 : ringOuter + 20).strength(0.25))
    sim.force('charge', d3.forceManyBody().strength(d => d.category === 'lan_device' ? -500 : -750))
    sim.force('radial', d3.forceRadial(ringOf, width / 2, height / 2)
      // EN: external hosts hold their outer ring firmly — a weak radial pull
      //     let link tension drag them INSIDE the LAN perimeter visually.
      // FR: les hôtes externes tiennent fermement leur anneau — une traction
      //     radiale trop faible laissait les liens les faire entrer dans le
      //     périmètre LAN à l'écran.
      .strength(d => d.id === 'local' ? 1 : d.category === 'lan_device' ? 0.55 : 0.6))
    // EN: LAN perimeter — dashed orange ring enclosing the center + the LAN
    //     orbit, so "my network" reads as a distinct zone from the internet
    //     ring. Redrawn each rebuild (2 elements — cheap).
    // FR: Périmètre LAN — anneau orange en pointillés englobant le centre +
    //     l'orbite des appareils locaux, pour que « mon réseau » se lise
    //     comme une zone distincte de l'anneau internet. Redessiné à chaque
    //     reconstruction (2 éléments — négligeable).
    {
      const local = allNodes.find(n => n.id === 'local')
      const cx = local?.x ?? width / 2
      const cy = local?.y ?? height / 2
      const pr = ringInner + 55
      perimG.current.selectAll('*').remove()
      const dc = delimRef.current
      perimG.current.append('circle')
        .attr('cx', cx).attr('cy', cy).attr('r', pr)
        .style('fill', dc).style('fill-opacity', 0.03)
        .style('stroke', dc).style('stroke-opacity', 0.4)
        .style('stroke-width', 1.2).attr('stroke-dasharray', '5,7')
        .attr('pointer-events', 'none')
      perimG.current.append('text')
        .attr('x', cx).attr('y', cy - pr - 10)
        .attr('text-anchor', 'middle')
        .attr('font-size', 10).attr('font-weight', 700)
        .attr('letter-spacing', 3)
        .style('fill', dc).style('fill-opacity', 0.75)
        .attr('pointer-events', 'none')
        .text(tRef.current('perim_lan'))
    }

    // EN: Collision covers node + label (~90 px wide → half-width ~45-55).
    // FR: La collision couvre nœud + étiquette (~90 px de large →
    //     demi-largeur ~45-55).
    sim.force('collision', d3.forceCollide(d => d.id === 'local' ? 62 : 55))

    // EN: Keyed joins — existing elements keep their DOM node (no flash,
    //     no zoom disruption); only genuinely new nodes enter, dead ones exit.
    // FR: Jointures par clé — les éléments existants gardent leur nœud DOM
    //     (pas de flash, pas de rupture de zoom) ; seuls les vrais nouveaux
    //     entrent, les morts sortent.
    const link = linkG.current.selectAll('line')
      .data(allEdges, d => d.id)
      .join('line')
      .style('stroke', d => d.color || 'var(--text-faint)')
      .style('stroke-opacity', d => d.dashed ? 0.32 : dense ? 0.18 : 0.4)
      .style('stroke-width', edgeWidth)
      .attr('stroke-dasharray', d => d.dashed ? '5,4' : null)
      .attr('class','peer-link')
    link.each(function (d) {
      let title = this.querySelector('title')
      if (!title) title = d3.select(this).append('title').node()
      if (title.textContent !== d.label) title.textContent = d.label
      this.__width = edgeWidth(d)
    })
    geometry.current = new Map(allEdges.map((edge, i) => {
      edge.phase = i * 439 % 1150
      return [edge.target.ip || edge.target.id, edge]
    }))

    linkSel.current = link

    const linkLabel = labelG.current.selectAll('text')
      .data(allEdges.length > 12 ? [] : allEdges, d => d.id)
      .join('text')
      .style('fill', 'var(--text-faint)')
      .attr('font-size', 9)
      .attr('text-anchor', 'middle')
      .text(d => d.dashed ? '' : d.label)

    labelSel.current = linkLabel

    const node = nodeG.current.selectAll('g.node')
      .data(allNodes, d => d.id)
      .join(
        enter => {
          const en = enter.append('g')
            .attr('class', 'node')
            .attr('cursor', 'pointer')
            .on('click', (_, d) => clickRef.current?.(dataRef.current.nodes[d.id] || dataRef.current.lanDevices[d.id] || d))
            .on('pointerenter', function (_, d) {
              if (d.id === 'local') return
              linkSel.current?.filter(e => e.target.id === d.id).classed('focused', true)
              this.parentNode.appendChild(this)
            })
            .on('pointerleave', () => linkSel.current?.classed('focused', false))
            .call(d3.drag().filter((e,d) => d.id !== 'local' && !e.button && !e.ctrlKey)
              .on('start', (e, d) => { if (!e.active) sim.alphaTarget(0.15).restart(); d.fx = d.x; d.fy = d.y })
              .on('drag',  (e, d) => { d.fx = e.x; d.fy = e.y })
              .on('end',   (e, d) => {
                if (!e.active) sim.alphaTarget(0).stop()
                d.x = d.fx; d.y = d.fy; paint.current?.()
                // EN: Lock the node where the user dropped it.
                // FR: Verrouiller le nœud là où l'utilisateur l'a déposé.
                posCache.current[d.id] = { x: d.x, y: d.y, fx: d.x, fy: d.y, moved: true }
              })
            )

          // EN: Soft halo behind local/LAN nodes.
          // FR: Halo doux derrière les nœuds locaux/LAN.
          en.filter(d => d.id === 'local' || d.category === 'lan_device')
            .append('circle')
            .attr('r', d => radius(d) + 6)
            .style('fill', d => d.color)
            .style('fill-opacity', 0.15)

          en.append('circle').attr('class','peer-disc')
            .attr('r', radius)
            .style('fill', d => d.color || 'var(--text-faint)')
            .style('fill-opacity', d => d.online === false ? 0.35 : 0.85)
            .style('stroke', d => d.online === false ? 'var(--text-faint)' : 'var(--surface)')
            .style('stroke-width', d => d.category === 'lan_device' ? 2.5 : 1.5)
            .attr('stroke-dasharray', d => d.online === false ? '4,3' : null)

          // EN: White Lucide icon inside the circle, via data-URI SVG.
          // FR: Icône Lucide blanche dans le cercle, via SVG en data-URI.
          const iconSize = d => d.id === 'local' ? 20 : d.category === 'lan_device' ? 16 : 12
          en.append('image')
            .attr('href', d => nodeIconURI(d))
            .attr('width',  d => iconSize(d))
            .attr('height', d => iconSize(d))
            .attr('x', d => -iconSize(d) / 2)
            .attr('y', d => -iconSize(d) / 2)
            .attr('pointer-events', 'none')
            .attr('opacity', d => d.online === false ? 0.4 : 0.9)

          en.append('text').attr('class', d => d.id === 'local' ? 'local-name' : 'peer-name')
            .attr('y', d => radius(d) + 11)
            .attr('text-anchor', 'middle')
            .style('fill', d => d.category === 'lan_device' ? 'var(--text)' : 'var(--text-dim)')
            .attr('font-size', d => d.category === 'lan_device' ? 10 : 9)
            .attr('font-weight', d => d.category === 'lan_device' ? '600' : '400')
            .text(d => nodeLabel(d, displayNameRef.current))

          // EN: Native tooltip — kept fresh by the metrics effect below.
          // FR: Infobulle native — maintenue à jour par l'effet métriques.
          en.append('title').text(d => nodeTitle(d, displayNameRef.current))

          return en
        },
        update => update,
        exit => exit.remove(),
      )

    nodeSel.current = node

    // EN: Alert rings are added/removed by the lightweight metrics effect —
    //     painted here too for freshly-entered nodes.
    // FR: Les anneaux d'alerte sont gérés par l'effet métriques léger —
    //     peints ici aussi pour les nœuds fraîchement entrés.
    paintAlertRings(node, alertedNodes, dataRef.current)

    // EN: Named so the synchronous convergence below can paint once —
    //     d3's manual tick() does NOT dispatch events (only the RAF loop
    //     does), so we must call the painter ourselves after stepping.
    // FR: Nommé pour que la convergence synchrone ci-dessous peigne une
    //     fois — le tick() manuel de d3 NE dispatche PAS les événements
    //     (seule la boucle RAF le fait), il faut donc appeler le peintre.
    const renderTick = () => {
      link.each(function ({source:a, target:b}) {
        if (this.__x1 !== a.x) this.setAttribute('x1', this.__x1 = a.x)
        if (this.__y1 !== a.y) this.setAttribute('y1', this.__y1 = a.y)
        if (this.__x2 !== b.x) this.setAttribute('x2', this.__x2 = b.x)
        if (this.__y2 !== b.y) this.setAttribute('y2', this.__y2 = b.y)
      })
      linkLabel
        .attr('x', d => (d.source.x + d.target.x) / 2)
        .attr('y', d => (d.source.y + d.target.y) / 2)
      node.each(function(d) {
        const transform = `translate(${d.x},${d.y})`
        if (this.__position !== transform) this.setAttribute('transform', this.__position = transform)
      })
    }
    paint.current = renderTick
    sim.on('tick', renderTick)

    // EN: Converge ONLY when something actually moved — new arrivals need
    //     up to 50 ticks to settle on their ring; with zero arrivals the pinned
    //     layout is already final. This is what freezes the UI during busy
    //     traffic otherwise.
    // FR: Converger SEULEMENT quand quelque chose a bougé — les nouveaux
    //     ont besoin de 50 itérations au maximum pour se poser sur leur anneau ; sans
    //     arrivée la mise en page épinglée est déjà finale. C'est ça qui
    //     gelait l'UI pendant le trafic dense.
    sim.stop()
    if (newCount > 0) {
      sim.alpha(0.4)
      const ticks = Math.min(50, 16 + newCount * 2)
      for (let i = 0; i < ticks; i++) sim.tick()
    }
    if (!interacted.current && zoomRef.current) {
      const bounds = allNodes.reduce((r,n) => Math.max(r,
        Math.abs(n.x - width/2) / Math.max(1,width/2-48),
        Math.abs(n.y - height/2) / Math.max(1,height/2-58)),1)
      const k = dense ? Math.max(.15, Math.min(1, Math.min(width, height-80) / (extent * 2 + 120))) : Math.max(.15,1/bounds)
      d3.select(svgRef.current).call(zoomRef.current.transform,
        d3.zoomIdentity.translate(width * (1-k)/2, height * (1-k)/2).scale(k))
    }
    const previous = posCache.current
    posCache.current = Object.create(null)
    allNodes.forEach(n => {
      n.fx = n.x; n.fy = n.y
      posCache.current[n.id] = { x: n.x, y: n.y, fx: n.x, fy: n.y, dense, dimensions, moved: previous[n.id]?.moved }
    })
    renderTick()
    // EN: Repaint WITH drift — the plain tick above wrote base positions.
    // FR: Repeindre AVEC la dérive — le tick ci-dessus a écrit les positions de base.
    floatPaint.current?.(performance.now())
    })
    return () => cancelAnimationFrame(raf)

    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [structKey, dimensions, dense])

  // ── Metrics refresh — NO simulation restart ──────────────────────────────
  // ── Rafraîchissement des métriques — SANS relancer la simulation ──────────
  useEffect(() => {
    const link = linkSel.current
    const node = nodeSel.current
    if (!link || !node) return

    const { nodes, edges, lanDevices } = dataRef.current
    // EN: Look up the LATEST datum by id — the objects bound in the sim are
    //     stale copies from the last structural rebuild.
    // FR: Chercher la donnée LA PLUS RÉCENTE par id — les objets liés dans la
    //     sim sont des copies périmées de la dernière reconstruction.
    link.each(function (d) {
      const value = edges[d.id] || d
      const width = edgeWidth(value)
      if (this.__width !== width) this.style.strokeWidth = width
      this.__width = width
      if (d.label !== value.label || d.dashed !== value.dashed) {
        d.label = value.label
        this.querySelector('title').textContent = d.label
        labelSel.current?.filter(l => l.id === d.id).text(value.dashed ? '' : d.label)
      }
      if (d.dashed !== value.dashed || d.color !== value.color) {
        Object.assign(d, {dashed:value.dashed, color:value.color})
        this.style.stroke = value.color || 'var(--text-faint)'
        this.style.strokeOpacity = value.dashed ? 0.32 : dense ? 0.18 : 0.4
        if (value.dashed) this.setAttribute('stroke-dasharray','5,4')
        else this.removeAttribute('stroke-dasharray')
      }
    })
    node.each(function (d) {
      const value = nodes[d.id] || lanDevices[d.id] || d
      if (this.__metric === value && this.__locale === t) return
      this.__metric = value
      this.__locale = t
      const title = this.querySelector('title')
      const label = this.querySelector('text:not(.alert-badge-txt)')
      const next = nodeTitle(value, displayNameRef.current)
      const text = nodeLabel(value, displayNameRef.current)
      if (title && title.textContent !== next) title.textContent = next
      if (label && label.textContent !== text) label.textContent = text
      const disc = this.querySelector('.peer-disc')
      if (disc && (d.color !== value.color || d.online !== value.online || d.category !== value.category || d.device_type !== value.device_type)) {
        disc.style.fill = value.color || 'var(--text-faint)'
        disc.style.fillOpacity = value.online === false ? 0.35 : 0.85
        disc.style.stroke = value.online === false ? 'var(--text-faint)' : 'var(--surface)'
        if (value.online === false) disc.setAttribute('stroke-dasharray','4,3')
        else disc.removeAttribute('stroke-dasharray')
        const icon = this.querySelector('image')
        icon.setAttribute('href', nodeIconURI(value))
        icon.setAttribute('opacity', value.online === false ? 0.4 : 0.9)
        Object.assign(d, {color:value.color, online:value.online, category:value.category, device_type:value.device_type})
      }
    })

    paintAlertRings(node, alertedNodes, dataRef.current)
  }, [nodes, edges, lanDevices, alertedNodes, t])

  // ── Gentle float — slow sinusoidal drift on top of the pinned layout.
  //     Each node gets a stable phase from its id, so bubbles bob organically
  //     without ever moving the layout or the user's view. Edges bend with
  //     their endpoints so links stay glued to their bubbles.
  // ── Flottement doux — dérive sinusoïdale lente par-dessus la mise en page
  //     épinglée. Chaque nœud a une phase stable dérivée de son id : les bulles
  //     ondulent organiquement sans jamais déplacer la mise en page ni la vue.
  //     Les arêtes suivent leurs extrémités — les liens restent collés.
  useEffect(() => {
    if (!motion || dense || window.matchMedia('(prefers-reduced-motion: reduce)').matches) return

    // EN: Deterministic phase 0..2π from the node id.
    // FR: Phase déterministe 0..2π dérivée de l'id du nœud.
    const phase = id => {
      let h = 0
      for (let i = 0; i < id.length; i++) h = (h * 31 + id.charCodeAt(i)) | 0
      return ((h >>> 0) % 628) / 100
    }
    const AMP = 4.5                                        // EN: px of drift / FR: amplitude en px
    let t0 = 0
    const driftX = d => d.id === 'local' ? 0 : Math.sin(t0 * 0.35 + phase(d.id)) * AMP
    const driftY = d => d.id === 'local' ? 0 : Math.cos(t0 * 0.28 + phase(d.id) * 1.3) * AMP

    // EN: Exposed via ref so a structural rebuild can repaint WITH drift —
    //     otherwise its plain renderTick snaps every bubble back to base
    //     for one frame = the visible "jump" when a new host appears.
    // FR: Exposé via ref pour qu'une reconstruction peigne AVEC la dérive —
    //     sinon son renderTick nu ramène toutes les bulles à la base pendant
    //     un frame = le « saut » visible quand un nouvel hôte apparaît.
    floatPaint.current = now => {
      t0 = now / 1000
      nodeSel.current?.attr('transform', d => {
        d.drawX = d.x + driftX(d)
        d.drawY = d.y + driftY(d)
        return `translate(${d.drawX},${d.drawY})`
      })
      linkSel.current
        ?.attr('x1', d => d.source.x + driftX(d.source))
        .attr('y1', d => d.source.y + driftY(d.source))
        .attr('x2', d => d.target.x + driftX(d.target))
        .attr('y2', d => d.target.y + driftY(d.target))
      labelSel.current
        ?.attr('x', d => (d.source.x + d.target.x) / 2 + (driftX(d.source) + driftX(d.target)) / 2)
        .attr('y', d => (d.source.y + d.target.y) / 2 + (driftY(d.source) + driftY(d.target)) / 2)
    }

    let raf, last = 0
    const frame = now => {
      raf = requestAnimationFrame(frame)
      if (document.hidden) return                          // EN: free when tab hidden / FR: gratuit onglet caché
      if (now - last < 40) return
      last = now
      floatPaint.current(now)
    }
    raf = requestAnimationFrame(frame)
    return () => {
      cancelAnimationFrame(raf)
      floatPaint.current = null
      linkSel.current?.each(function () { this.__x1 = this.__y1 = this.__x2 = this.__y2 = null })
      nodeSel.current?.each(function (d) { delete d.drawX; delete d.drawY; this.__position = null })
      paint.current?.()
    }
  }, [motion, dense])

  // App filters both endpoints before joining. No additional opacity pass.
  useEffect(() => {
    const peers = activity(packets || [], performance.now())
    const layer = flow.current
    if (!layer) return
    if (!peers.size) { layer.attr('d', null); return }
    const expires = Math.max(...[...peers.values()].flatMap(p => Object.values(p))) + LIFE
    const reduced = window.matchMedia('(prefers-reduced-motion: reduce)')
    let frame, last = -Infinity
    function draw(now) {
      if (now - last >= 40) {
        last = now
        const paths = arrows(peers, geometry.current, now, zoomTf.current?.k || 1, reduced.matches)
        layer.each(function (dir) {
          if (this.getAttribute('d') !== paths[dir]) this.setAttribute('d', paths[dir])
        })
      }
      if (now < expires) {
        frame = requestAnimationFrame(draw)
      } else layer.attr('d', null)
    }
    frame = requestAnimationFrame(draw)
    return () => cancelAnimationFrame(frame)
  }, [packets, structKey])

  // EN: Transparent SVG — the AuroraCurtain canvas underneath supplies the
  //     backdrop. / FR: SVG transparent — le canvas AuroraCurtain dessous
  //     fournit la toile de fond.
  return <>
    <svg ref={svgRef} className={dense ? 'host-map dense' : 'host-map'} style={{ width: '100%', height: '100%', background: 'transparent' }} />
    <svg aria-hidden="true" style={{position:'absolute',inset:0,width:'100%',height:'100%',
      pointerEvents:'none',contain:'strict',willChange:'transform'}}>
      <g ref={overlay} className="live-flows" />
    </svg>
  </>
}

/**
 * EN: Sync pulsing red alert rings with the current alerted-node set —
 *     adds rings to newly-alerted nodes, removes them elsewhere. Works on
 *     live selections, so it costs nothing when nothing changed.
 * FR: Synchroniser les anneaux rouges pulsants avec l'ensemble actuel des
 *     nœuds en alerte — ajoute des anneaux aux nœuds nouvellement alertés,
 *     les retire ailleurs. Travaille sur les sélections vivantes, donc ne
 *     coûte rien quand rien n'a changé.
 */
function paintAlertRings(nodeSel, alertedNodes, data) {
  // EN: Severity theatre — a critical alert must be UNMISSABLE: a thick
  //     red ring + an expanding radar ping + a "!" badge + a red-tinted
  //     label. Warning gets a pulsing amber ring. An identified online
  //     LAN device with no alert wears a static green "safe" ring.
  //     Info alerts paint nothing.
  // FR: Théâtre de sévérité — une alerte critique doit être IMPOSSIBLE À
  //     RATER : anneau rouge épais + ping radar expansif + badge « ! » +
  //     étiquette teintée rouge. Warning = anneau orange pulsant. Un
  //     appareil LAN identifié/en ligne sans alerte porte un anneau vert
  //     « sûr » fixe. Les alertes info ne peignent rien.
  const RING_COLORS = { critical: '#ef4444', warning: '#f59e0b' }
  nodeSel.each(function (bound) {
    const d = data.nodes[bound.id] || data.lanDevices[bound.id] || bound
    const sev = alertedNodes.get?.(d.id)
      || (d.alerted ? (d.alert_severity || 'warning') : null)
    const safe = !sev && d.category === 'lan_device'
      && (d.hostname || d.vendor) && d.online !== false
    const want = sev ? `alert:${sev}` : (safe ? 'safe' : null)

    if ((this.__ring ?? null) === want) return
    this.__ring = want
    const g = d3.select(this)
    // EN: Wipe every decoration layer — ring, ping, badge — then repaint
    //     for the new state.
    // FR: Effacer toutes les couches décoratives — anneau, ping, badge —
    //     puis repeindre pour le nouvel état.
    g.selectAll('.status-ring,.status-ping,.alert-badge,.alert-badge-txt').remove()

    // EN: Label tint follows the verdict.
    // FR: La teinte de l'étiquette suit le verdict.
    g.select('text').style('fill',
      sev === 'critical' ? 'var(--red-text)'
      : sev === 'warning' ? 'var(--warn-text)'
      : (d.category === 'lan_device' ? 'var(--text)' : 'var(--text-dim)'))

    if (!want) return

    const baseR = radius(d)
    const c = g.insert('circle', ':first-child')
      .attr('class', 'status-ring')
      .attr('data-kind', want)
      .attr('r', baseR + 9)
      .style('fill', 'none')
    if (want === 'safe') {
      c.style('stroke', '#22c55e').style('stroke-opacity', 0.5)
        .style('stroke-width', 1.2)
      return
    }
    if (sev === 'critical') {
      // EN: Thick steady ring …
      // FR: Anneau fixe épais …
      c.style('stroke', '#ef4444').style('stroke-opacity', 0.9)
        .style('stroke-width', 2.5)
      // EN: … + radar ping expanding outward and fading — reads as an
      //     alarm, not a status.
      // FR: … + ping radar qui s'étend et s'estompe — se lit comme une
      //     alarme, pas un statut.
      g.insert('circle', ':first-child')
        .attr('class', 'status-ping')
        .attr('r', baseR + 6)
        .style('fill', 'none')
        .style('stroke', '#ef4444')
        .style('stroke-width', 2)
        .style('--ping-end', (baseR + 28) + 'px')
      // EN: "!" badge pinned at the node's top-right.
      // FR: Badge « ! » épinglé en haut à droite du nœud.
      g.append('circle')
        .attr('class', 'alert-badge')
        .attr('cx', baseR - 1).attr('cy', -(baseR - 1))
        .attr('r', 5.5).style('fill', '#ef4444')
      g.append('text')
        .attr('class', 'alert-badge-txt')
        .attr('x', baseR - 1).attr('y', -(baseR - 1) + 3)
        .attr('text-anchor', 'middle')
        .style('fill', '#fff').attr('font-size', 8)
        .attr('font-weight', 'bold').text('!')
      return
    }
    c.style('stroke', RING_COLORS[sev] || '#f59e0b')
      .style('stroke-opacity', 0.7)
      .style('stroke-width', 1.5)
  })
}
