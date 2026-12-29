import { test, expect } from 'vitest'
import { groupEdges, arrows, activity, LIFE } from './flows'

test('parallel protocols share geometry and preserve separate raw counters', () => {
  const edge = Object.freeze({source:'local', target:'a', protocol:'TCP', bytes:10})
  const grouped = Object.values(groupEdges({one:edge, two:{...edge, protocol:'UDP',target:{id:'a'}}}))
  expect(grouped).toHaveLength(1)
  expect(grouped[0]).toMatchObject({bytes:20, label:'TCP · UDP'})
  expect(edge.bytes).toBe(10)
})

test('only observed in/out packets are live and expire', () => {
  const packets = [{src:'a',direction:'in',seenAt:1}, {dst:'a',direction:'out',seenAt:2},
    {src:'b',direction:'other',seenAt:3}]
  expect([...activity(packets, 5)]).toEqual([['a',{in:1,out:2}]])
  expect(activity(packets, LIFE+2).size).toBe(0)
})

test('simultaneous directions are separated and point opposite ways', () => {
  const peers = new Map([['a',{in:1,out:1}]])
  const geometry = new Map([['a',{source:{x:0,y:0},target:{x:250,y:0},phase:0}]])
  const {out, in:back} = arrows(peers, geometry, 575, 1, false)
  const points = d => d.slice(1).split('L').map(p => p.split(',').map(Number))
  expect(points(out)[1][0]).toBeGreaterThan(points(out)[0][0])
  expect(points(back)[1][0]).toBeLessThan(points(back)[0][0])
  expect(points(out)[1][1]).not.toBe(points(back)[1][1])
  expect(arrows(peers, geometry, 500, 1, true)).toEqual(arrows(peers, geometry, 600, 1, true))
  expect(arrows(peers, new Map(), 575, 1, false)).toEqual({in:'',out:''})
})

test('coincident rays cannot stack duplicate arrowheads', () => {
  const peers = new Map([['a',{out:1}], ['b',{out:1}]])
  const edge = {source:{x:0,y:0},target:{x:250,y:0},phase:0}
  const geometry = new Map([['a',edge],['b',edge]])
  expect(arrows(peers,geometry,500,1,false).out.match(/M/g)).toHaveLength(1)
})
