# Rebuilds Figure 1 (architecture) as a static SVG in the same style as the charts.
H = 72; W1 = 200; W2 = 220; C1 = 120; C2 = 380; C3 = 640
R1, R2, R3, R4, R5 = [104, 216, 328, 440, 552].map { |r| r - 60 }
EDGE = '#808080'; ACC = '#0000FF'; INK = '#000000'; QUIET = '#555555'
F = "font-family='Arial, Helvetica, sans-serif'"
o = []
o << "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 760 540' width='760' height='540'><rect width='760' height='540' fill='#fff'/>"
o << "<defs><marker id='a' viewBox='0 0 10 10' refX='9' refY='5' markerWidth='6' markerHeight='6' orient='auto-start-reverse'><path d='M0 0L10 5L0 10z' fill='#{EDGE}'/></marker></defs>"
t = ->(x, y, s, size: 11.5, bold: false, fill: INK) { o << "<text x='#{x}' y='#{y}' #{F} font-size='#{size}' text-anchor='middle'#{bold ? " font-weight='bold'" : ''} fill='#{fill}'>#{s.gsub('&', '&amp;')}</text>" }
box = lambda do |cx, cy, w, main, title, l1, l2, q1 = false, q2 = true|
  o << "<rect x='#{cx - w / 2}' y='#{cy - H / 2}' width='#{w}' height='#{H}' rx='8' fill='#{main ? ACC : 'none'}' fill-opacity='#{main ? 0.12 : 1}' stroke='#{main ? ACC : EDGE}' stroke-width='#{main ? 2 : 1.25}'/>"
  t.(cx, cy - 12, title, size: 13, bold: true)
  t.(cx, cy + 8, l1, fill: q1 ? QUIET : INK)
  t.(cx, cy + 24, l2, fill: q2 ? QUIET : INK)
end
o << "<g fill='none' stroke='#{EDGE}' stroke-width='1.25'>"
[[R1, R2], [R2, R3], [R3, R4], [R4, R5]].each { |a, b| o << "<path d='M#{C2} #{a + H / 2}V#{b - H / 2}' marker-end='url(#a)'/>" }
o << "<path d='M#{C1 + W1 / 2} #{R2}H#{C2 - W2 / 2}' marker-end='url(#a)'/>"
o << "<path d='M#{C2 + W2 / 2} #{R3}H#{C3 - W1 / 2}' marker-end='url(#a)'/>"
o << "<path d='M#{C2 - W2 / 2} #{R4}H#{C1 + W1 / 2}' marker-start='url(#a)' marker-end='url(#a)'/>"
o << "<path d='M#{C2 + W2 / 2} #{R4}H#{C3 - W1 / 2}' marker-end='url(#a)'/></g>"
box.(C2, R1, W2, false, 'Human principal', 'Approves the task’s intent', 'Entitlements cap all authority')
box.(C2, R2, W2, false, 'Token exchange (RFC 8693)', 'Scope = intent ∩ entitlements', 'Bound to agent key, 15-min TTL')
box.(C2, R3, W2, false, 'Agent instance', 'Holds task-scoped credential', 'Revoked when the task ends')
box.(C2, R4, W2, true, 'Policy decision point', 'Checks binding, scope, impact', 'Allow, deny or step up', false, false)
box.(C2, R5, W2, false, 'Tools and cloud resources', 'FIPS 199 low, moderate, high', 'Reached only through the PEP')
box.(C1, R2, W1, false, 'Identity provider', 'Human entitlements', 'and role assignments')
box.(C1, R4, W1, false, 'Step-up approver', 'Initiator, or second', 'approver for high impact', false, false)
box.(C3, R3, W1, false, 'Sub-agent', 'Scope must be a subset', 'of the parent’s, depth ≤ 2', false, false)
box.(C3, R4, W1, false, 'Hash-chained audit log', 'Human, task, agent, chain', 'Agents cannot write to it')
[['approves intent', R1, R2], ['issues credential', R2, R3], ['every tool call', R3, R4], ['allowed calls only', R4, R5]].each do |s, a, b|
  o << "<text x='#{C2 + 12}' y='#{(a + b) / 2 + 4}' #{F} font-size='11.5' fill='#{QUIET}'>#{s}</text>"
end
o << '</svg>'
File.write(ARGV[0], o.join("\n"))
