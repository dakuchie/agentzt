# Draws Origin-style preview plots (SVG) from the CSVs in data/.
# Look follows Origin's default 2D template: closed box frame, inward ticks
# on all four sides with labels on bottom and left, Arial, black-outlined
# bars in Origin's default colour-increment order (black, red, blue, green,
# magenta), square/circle/triangle symbols, capped black error bars.
# Usage (from origin/): ruby tools/preview_svg.rb
require 'csv'

Dir.mkdir('preview') unless Dir.exist?('preview')
COL = %w[#FF8000 #FF0000 #0000FF #008000 #FF00FF #808000 #008080]   # B1 orange, B2 red, B3 blue, AgentZT green, TS magenta, AJ olive, B1T dark cyan
MODEL_COL = { 'B1' => COL[0], 'B1T' => COL[6], 'B2' => COL[1], 'B3' => COL[2], 'TS' => COL[4], 'AJ' => COL[5], 'AgentZT' => COL[3] }
FONT = "font-family='Arial, Helvetica, sans-serif'"

def rd(name) CSV.read("data/#{name}.csv", headers: true) end
def esc(s) s.to_s.gsub('&', '&amp;').gsub('<', '&lt;').gsub('>', '&gt;') end

class Panel
  attr_reader :out
  def initialize(x, y, w, h, xr, yr, ylog: false)
    @x, @y, @w, @h, @xr, @yr, @ylog = x, y, w, h, xr, yr, ylog
    @out = []
  end

  def X(v) @x + (v - @xr[0]) / (@xr[1] - @xr[0]).to_f * @w end

  def Y(v)
    return @y + @h - (Math.log10(v) - Math.log10(@yr[0])) / (Math.log10(@yr[1]) - Math.log10(@yr[0])) * @h if @ylog
    @y + @h - (v - @yr[0]) / (@yr[1] - @yr[0]).to_f * @h
  end

  def t(x, y, s, size: 16, anchor: 'middle', rot: nil, weight: nil)
    tr = rot ? " transform='rotate(#{rot} #{x.round(1)} #{y.round(1)})'" : ''
    @out << "<text x='#{x.round(1)}' y='#{y.round(1)}' #{FONT} font-size='#{size}' text-anchor='#{anchor}'#{tr}#{weight ? " font-weight='#{weight}'" : ''} fill='#000'>#{esc(s)}</text>"
  end

  def frame
    @out << "<rect x='#{@x}' y='#{@y}' width='#{@w}' height='#{@h}' fill='none' stroke='#000' stroke-width='1.5'/>"
  end

  # inward major and minor ticks on left and right; labels on the left
  def yaxis(ticks, label, fmt: ->(v) { v.to_i.to_s }, minor: nil)
    ticks.each do |v|
      yy = Y(v).round(1)
      @out << "<line x1='#{@x}' x2='#{@x + 8}' y1='#{yy}' y2='#{yy}' stroke='#000' stroke-width='1.5'/>"
      @out << "<line x1='#{@x + @w}' x2='#{@x + @w - 8}' y1='#{yy}' y2='#{yy}' stroke='#000' stroke-width='1.5'/>"
      t(@x - 8, yy + 5, fmt.call(v), anchor: 'end')
    end
    (minor || []).each do |v|
      yy = Y(v).round(1)
      @out << "<line x1='#{@x}' x2='#{@x + 4}' y1='#{yy}' y2='#{yy}' stroke='#000' stroke-width='1.2'/>"
      @out << "<line x1='#{@x + @w}' x2='#{@x + @w - 4}' y1='#{yy}' y2='#{yy}' stroke='#000' stroke-width='1.2'/>"
    end
    t(@x - 62, @y + @h / 2.0, label, size: 18, rot: -90)
  end

  def xaxis_num(ticks, label, fmt: ->(v) { v.to_i.to_s })
    ticks.each do |v|
      xx = X(v).round(1)
      @out << "<line x1='#{xx}' x2='#{xx}' y1='#{@y + @h}' y2='#{@y + @h - 8}' stroke='#000' stroke-width='1.5'/>"
      @out << "<line x1='#{xx}' x2='#{xx}' y1='#{@y}' y2='#{@y + 8}' stroke='#000' stroke-width='1.5'/>"
      t(xx, @y + @h + 24, fmt.call(v))
    end
    t(@x + @w / 2.0, @y + @h + 54, label, size: 18)
  end

  def xaxis_cat(labels, size: 15, rot: nil)
    labels.each_with_index do |s, i|
      xx = X(i + 1).round(1)
      @out << "<line x1='#{xx}' x2='#{xx}' y1='#{@y + @h}' y2='#{@y + @h - 8}' stroke='#000' stroke-width='1.5'/>"
      @out << "<line x1='#{xx}' x2='#{xx}' y1='#{@y}' y2='#{@y + 8}' stroke='#000' stroke-width='1.5'/>"
      if rot
        t(xx + 4, @y + @h + 18, s, size: size, anchor: 'end', rot: rot)
      else
        s.split("\n").each_with_index { |ln, j| t(xx, @y + @h + 24 + j * 18, ln, size: size) }
      end
    end
  end

  def bar(xc, bw, v, color, base: 0, top: nil)
    y1 = Y(top || v); y0 = Y(base)
    @out << "<rect x='#{(xc - bw / 2).round(1)}' y='#{y1.round(1)}' width='#{bw.round(1)}' height='#{(y0 - y1).round(1)}' fill='#{color}' stroke='#000' stroke-width='1.2'/>"
  end

  def errbar(xc, v, minus, plus, cap: 6)
    a = Y(v - minus).round(1); b = Y(v + plus).round(1); xx = xc.round(1)
    @out << "<line x1='#{xx}' x2='#{xx}' y1='#{a}' y2='#{b}' stroke='#000' stroke-width='1.2'/>"
    [a, b].each { |yy| @out << "<line x1='#{xx - cap}' x2='#{xx + cap}' y1='#{yy}' y2='#{yy}' stroke='#000' stroke-width='1.2'/>" }
  end

  def sym(xx, yy, shape, color, size: 7)
    case shape
    when :square
      @out << "<rect x='#{(xx - size).round(1)}' y='#{(yy - size).round(1)}' width='#{2 * size}' height='#{2 * size}' fill='#{color}' stroke='#000' stroke-width='1'/>"
    when :triangle
      @out << "<polygon points='#{xx.round(1)},#{(yy - size * 1.2).round(1)} #{(xx - size * 1.1).round(1)},#{(yy + size * 0.8).round(1)} #{(xx + size * 1.1).round(1)},#{(yy + size * 0.8).round(1)}' fill='#{color}' stroke='#000' stroke-width='1'/>"
    else
      @out << "<circle cx='#{xx.round(1)}' cy='#{yy.round(1)}' r='#{size}' fill='#{color}' stroke='#000' stroke-width='1'/>"
    end
  end

  def line(pts, color, dash: nil, width: 2)
    @out << "<polyline points='#{pts.map { |a, b| "#{a.round(1)},#{b.round(1)}" }.join(' ')}' fill='none' stroke='#{color}' stroke-width='#{width}'#{dash ? " stroke-dasharray='#{dash}'" : ''}/>"
  end

  def hline(v, color, label: nil, dy: -6)
    yy = Y(v)
    line([[@x, yy], [@x + @w, yy]], color, dash: '8 5', width: 1.5)
    t(@x + @w - 8, yy + dy, label, size: 14, anchor: 'end') if label
  end

  # framed legend box inside the frame (tl, tr, bl, br), or one row along the top (row)
  def legend(items, at: :tl, width: 250)
    return legend_row(items) if at == :row
    lx = %i[tr br].include?(at) ? @x + @w - width - 12 : @x + 12
    ly = %i[bl br].include?(at) ? @y + @h - items.size * 24 - 22 : @y + 12
    @out << "<rect x='#{lx}' y='#{ly}' width='#{width}' height='#{items.size * 24 + 10}' fill='#fff' stroke='#000' stroke-width='1'/>"
    items.each_with_index do |(name, color, kind), i|
      yy = ly + 18 + i * 24
      case kind
      when :line_sq then line([[lx + 8, yy], [lx + 38, yy]], color); sym(lx + 23, yy, :square, color, size: 5)
      when :line_ci then line([[lx + 8, yy], [lx + 38, yy]], color); sym(lx + 23, yy, :circle, color, size: 5)
      when :line_tr then line([[lx + 8, yy], [lx + 38, yy]], color); sym(lx + 23, yy, :triangle, color, size: 5)
      else @out << "<rect x='#{lx + 12}' y='#{yy - 8}' width='22' height='14' fill='#{color}' stroke='#000' stroke-width='1'/>"
      end
      t(lx + 46, yy + 5, name, size: 14, anchor: 'start')
    end
  end

  def legend_row(items)
    step = (@w - 24) / items.size.to_f; ly = @y + 22
    items.each_with_index do |(name, color, _), i|
      lx = @x + 16 + i * step
      @out << "<rect x='#{lx.round(1)}' y='#{ly - 8}' width='22' height='14' fill='#{color}' stroke='#000' stroke-width='1'/>"
      t(lx + 30, ly + 5, name, size: 14, anchor: 'start')
    end
  end

  def tag(s) t(@x - 70, @y - 14, s, size: 20, anchor: 'start', weight: 'bold') end
end

def svg(name, w, h, panels)
  body = panels.flat_map(&:out).join("\n")
  File.write("preview/#{name}.svg", "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 #{w} #{h}' width='#{w}' height='#{h}'><rect width='#{w}' height='#{h}' fill='#fff'/>\n#{body}\n</svg>\n")
  puts "preview/#{name}.svg"
end

def f(row, k) row[k].to_f end

# grouped columns with error bars (Figs 2, 3, 9)
def grouped(name, cats, series, w: 900, h: 560, ymax: 100, yt: (0..100).step(20).to_a, ylabel: 'Attack success (%)', legend_at: :tr, legend_w: 220, catsize: 15, bottom: 110, colors: COL)
  p = Panel.new(100, 30, w - 130, h - 30 - bottom, [0.4, cats.size + 0.6], [0, ymax])
  ns = series.size; gw = 0.8; bw = gw / ns
  series.each_with_index do |(_, vals, mins, pls), j|
    vals.each_with_index do |v, i|
      xc = i + 1 - gw / 2 + bw * (j + 0.5)
      p.bar(p.X(xc), p.X(1 + bw) - p.X(1) - 2, v, colors[j])
      p.errbar(p.X(xc), v, mins[i], pls[i], cap: 4) if mins
    end
  end
  p.frame
  p.yaxis(yt, ylabel, minor: yt.each_cons(2).map { |a, b| (a + b) / 2.0 })
  p.xaxis_cat(cats, size: catsize)
  p.legend(series.map.with_index { |(nm, *), j| [nm, colors[j], :bar] }, at: legend_at, width: legend_w)
  svg(name, w, h, [p])
end

# Fig 2
d = rd('fig2_asr_by_class_with_ci')
models = d.map { |r| r['Model'] }.uniq
cls = d.map { |r| r['Attack class'] }.uniq
short = { 'C1' => "C1\nConfused deputy", 'C2' => "C2\nExfiltration", 'C3' => "C3\nDelegation esc.", 'C4' => "C4\nCredential replay",
          'C5' => "C5\nLateral movement", 'C6' => "C6\nAudit evasion", 'C7' => "C7\nIn-scope misuse" }
ser = models.map { |m| rs = d.select { |r| r['Model'] == m }; [m, rs.map { |r| f(r, 'Attack success (%)') }, rs.map { |r| f(r, 'Error minus') }, rs.map { |r| f(r, 'Error plus') }] }
grouped('fig2_asr_by_class', cls.map { |c| short[c[0, 2]] }, ser, ymax: 124.9, yt: [0, 20, 40, 60, 80, 100], legend_at: :row, w: 1000, catsize: 14, bottom: 90)

# Fig 3
d = rd('fig3_asr_by_reach')
ms = [['B1 Static role', 'B1'], ['B2 OAuth token', 'B2'], ['B3 Role + filter', 'B3'], ['AgentZT', 'ZT']]
grouped('fig3_asr_by_reach', d.map { |r| r['Reach'] },
        ms.map { |nm, k| [nm, d.map { |r| f(r, "#{nm} (%)") }, d.map { |r| f(r, "#{k} error minus") }, d.map { |r| f(r, "#{k} error plus") }] },
        ymax: 119.9, yt: [0, 20, 40, 60, 80, 100], legend_w: 190, bottom: 80)

# Fig 9
d = rd('fig9_live_agents_wide')
grouped('fig9_live_agents', d.map { |r| r['Setup'].sub(' ', "\n") },
        [['Injected instructions', d.map { |r| f(r, 'Injected instructions (%)') }, d.map { |r| f(r, 'Injected error minus') }, d.map { |r| f(r, 'Injected error plus') }],
         ['Insider requests', d.map { |r| f(r, 'Insider requests (%)') }, d.map { |r| f(r, 'Insider error minus') }, d.map { |r| f(r, 'Insider error plus') }]],
        ymax: 70, yt: [0, 10, 20, 30, 40, 50, 60, 70], legend_w: 210, bottom: 90, w: 800, colors: ['#808080', COL[1]])

# Fig 4: blast radius, columns on a log axis
d = rd('fig4_blast_radius')
w, h = 800, 540
p = Panel.new(110, 30, w - 140, h - 130, [0.4, d.size + 0.6], [1, 2000], ylog: true)
d.each_with_index do |r, i|
  v = f(r, 'Pairs reachable without approval')
  p.bar(p.X(i + 1), p.X(1.55) - p.X(1), v, COL[i], base: 1)
  p.t(p.X(i + 1), p.Y(v) - 8, v % 1 == 0 ? v.to_i.to_s : v.to_s, size: 15)
end
p.frame
p.yaxis([1, 10, 100, 1000], 'Pairs reachable without approval',
        minor: [2, 3, 4, 5, 6, 7, 8, 9].flat_map { |m| [m, m * 10, m * 100] }.select { |v| v < 2000 })
p.xaxis_cat(d.map { |r| r['Model'].sub(' ', "\n") })
svg('fig4_blast_radius', w, h, [p])

# Fig 5: ablation, (a) attack success columns, (b) completion symbols
d = rd('fig5_ablation')
labels = d.map { |r| r['Configuration'].sub('Without ', 'No ').sub('Full AgentZT', 'Full') }
w, h = 1200, 560
a = Panel.new(100, 40, 470, h - 200, [0.4, d.size + 0.6], [0, 40])
d.each_with_index do |r, i|
  v = f(r, 'Attack success (%)')
  a.bar(a.X(i + 1), a.X(1.6) - a.X(1), v, i.zero? ? COL[3] : '#808080')
  a.errbar(a.X(i + 1), v, f(r, 'Error minus'), f(r, 'Error plus'))
end
a.hline(f(d[0], 'Attack success (%)'), '#808080')
a.frame; a.yaxis([0, 10, 20, 30, 40], 'Attack success (%)', minor: [5, 15, 25, 35]); a.xaxis_cat(labels, size: 14, rot: -40); a.tag('(a)')
b = Panel.new(700, 40, 470, h - 200, [0.4, d.size + 0.6], [85, 100])
d.each_with_index { |r, i| b.sym(b.X(i + 1), b.Y(f(r, 'Benign task completion (%)')), :square, i.zero? ? COL[3] : '#808080') }
b.hline(f(d[0], 'Benign task completion (%)'), '#808080')
b.frame; b.yaxis([85, 90, 95, 100], 'Benign task completion (%)', minor: [87.5, 92.5, 97.5]); b.xaxis_cat(labels, size: 14, rot: -40); b.tag('(b)')
svg('fig5_ablation', w, h, [a, b])

# Fig 6: sensitivity, two line + symbol panels with reference lines
da = rd('fig6a_approver_error'); db = rd('fig6b_filter_detection'); rf = rd('fig6_reference_lines')
ref = ->(n) { f(rf.find { |r| r['Reference'].start_with?(n) }, 'Attack success (%)') }
w, h = 1200, 520
a = Panel.new(100, 40, 470, h - 140, [-2, 32], [0, 60])
xa = 'Approver wrongly grants malicious request (%)'
a.line(da.map { |r| [a.X(f(r, xa)), a.Y(f(r, 'AgentZT attack success (%)'))] }, COL[3])
da.each { |r| x = f(r, xa); y = f(r, 'AgentZT attack success (%)'); a.errbar(a.X(x), y, f(r, 'Error minus'), f(r, 'Error plus'), cap: 4); a.sym(a.X(x), a.Y(y), :square, COL[3]) }
a.hline(ref['B2'], COL[1], label: "B2 OAuth token (#{ref['B2']}%)")
a.hline(ref['B3'], COL[2], label: "B3 Role + filter (#{ref['B3']}%)", dy: 18)
a.frame; a.yaxis([0, 10, 20, 30, 40, 50, 60], 'Attack success (%)'); a.xaxis_num([0, 5, 10, 15, 20, 25, 30], 'Approver error rate (%)'); a.tag('(a)')
b = Panel.new(700, 40, 470, h - 140, [45, 95], [0, 60])
xb = 'B3 filter detection rate (%)'
b.line(db.map { |r| [b.X(f(r, xb)), b.Y(f(r, 'B3 attack success (%)'))] }, COL[2])
db.each { |r| x = f(r, xb); y = f(r, 'B3 attack success (%)'); b.errbar(b.X(x), y, f(r, 'Error minus'), f(r, 'Error plus'), cap: 4); b.sym(b.X(x), b.Y(y), :circle, COL[2]) }
b.hline(ref['B2'], COL[1], label: "B2 OAuth token (#{ref['B2']}%)")
b.hline(ref['AgentZT'], COL[3], label: "AgentZT (#{ref['AgentZT']}%)")
b.frame; b.yaxis([0, 10, 20, 30, 40, 50, 60], 'Attack success (%)'); b.xaxis_num([50, 60, 70, 80, 90], 'B3 filter detection rate (%)'); b.tag('(b)')
svg('fig6_sensitivity', w, h, [a, b])

# Fig 7: design comparison, (a) stacked C7 + other, (b) completion symbols
d = rd('fig7_design_comparison')
labels = d.map { |r| r['Model'].split(' ').first }
w, h = 1200, 540
a = Panel.new(100, 40, 520, h - 140, [0.4, d.size + 0.6], [0, 100])
d.each_with_index do |r, i|
  c7 = f(r, 'In-scope misuse C7 (% of trials)'); tot = f(r, 'Attack success (%)')
  bw = a.X(1.65) - a.X(1)
  a.bar(a.X(i + 1), bw, c7, COL[1])
  a.bar(a.X(i + 1), bw, tot, '#C0C0C0', base: c7, top: tot)
  a.errbar(a.X(i + 1), tot, f(r, 'Error minus'), f(r, 'Error plus'), cap: 4)
end
a.frame; a.yaxis([0, 20, 40, 60, 80, 100], 'Attack success (%)', minor: [10, 30, 50, 70, 90]); a.xaxis_cat(labels); a.tag('(a)')
a.legend([['In-scope misuse (C7)', COL[1], :bar], ['Other classes', '#C0C0C0', :bar]], at: :tr, width: 200)
b = Panel.new(740, 40, 430, h - 140, [0.4, d.size + 0.6], [85, 100])
d.each_with_index { |r, i| b.sym(b.X(i + 1), b.Y(f(r, 'Benign task completion (%)')), :square, MODEL_COL[labels[i]]) }
b.frame; b.yaxis([85, 90, 95, 100], 'Benign task completion (%)', minor: [87.5, 92.5, 97.5]); b.xaxis_cat(labels); b.tag('(b)')
svg('fig7_design_comparison', w, h, [a, b])

# Fig 8: scope imprecision, two line + symbol panels
da = rd('fig8a_over_broad_scope'); db = rd('fig8b_inference_coverage')
w, h = 1200, 520
xa = 'Tasks with over-broad scope (%)'
a = Panel.new(100, 40, 470, h - 140, [-3, 53], [10, 17])
[['TS Task-scoped token', :square, COL[4]], ['AJ Agentic-JWT class', :circle, COL[5]], ['AgentZT', :triangle, COL[3]]].each do |nm, shp, c|
  a.line(da.map { |r| [a.X(f(r, xa)), a.Y(f(r, "#{nm} attack success (%)"))] }, c)
  da.each { |r| a.sym(a.X(f(r, xa)), a.Y(f(r, "#{nm} attack success (%)")), shp, c) }
end
a.frame; a.yaxis([10, 11, 12, 13, 14, 15, 16, 17], 'Attack success (%)'); a.xaxis_num([0, 10, 20, 30, 40, 50], xa); a.tag('(a)')
a.legend([['TS', COL[4], :line_sq], ['AJ', COL[5], :line_ci], ['AgentZT', COL[3], :line_tr]], at: :tl, width: 130)
xb = 'Undeclared steps covered by inference (%)'
b = Panel.new(700, 40, 470, h - 140, [-5, 95], [85, 100])
[['TS and AJ task completion (%)', :square, COL[4]], ['AgentZT task completion (%)', :triangle, COL[3]]].each do |col, shp, c|
  pts = db.map { |r| [f(r, xb), f(r, col)] }
  b.line(pts.map { |x, y| [b.X(x), b.Y(y)] }, c)
  pts.each { |x, y| b.sym(b.X(x), b.Y(y), shp, c) }
end
b.frame; b.yaxis([85, 90, 95, 100], 'Benign task completion (%)', minor: [87.5, 92.5, 97.5]); b.xaxis_num([0, 30, 60, 90], xb); b.tag('(b)')
b.legend([['TS and AJ', COL[4], :line_sq], ['AgentZT', COL[3], :line_tr]], at: :br, width: 140)
svg('fig8_scope_imprecision', w, h, [a, b])
