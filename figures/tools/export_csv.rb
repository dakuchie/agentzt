# Exports the data behind Figures 2-9 as Origin-ready CSV files.
# Usage (from figures/): ruby tools/export_csv.rb ../results
# Percentages are written on a 0-100 scale. Error columns are +/- distances
# from the value (Origin's "Y Error" plus/minus columns), from Wilson 95% CIs.
require 'json'

RES = ARGV[0] || '../results'
r = JSON.parse(File.read(File.join(RES, 'results.json')))
Dir.mkdir('data') unless Dir.exist?('data')

NAMES = { 'B1' => 'B1 Static role', 'B1T' => 'B1T Least-privilege role', 'B2' => 'B2 OAuth token',
          'B3' => 'B3 Role + filter', 'TS' => 'TS Task-scoped token', 'AJ' => 'AJ Agentic-JWT class', 'ZT' => 'AgentZT' }

def pc(x) (x * 100).round(2) end

def wilson(k, n)
  return [0.0, 0.0] if n.zero?
  z = 1.96; p = k.to_f / n; d = 1 + z * z / n
  c = (p + z * z / (2 * n)) / d
  h = z * Math.sqrt(p * (1 - p) / n + z * z / (4.0 * n * n)) / d
  [[0, c - h].max, [1, c + h].min]
end

def err(v, ci) [pc(v - ci[0]).round(2), pc(ci[1] - v).round(2)] end

def write(name, header, rows)
  File.open("data/#{name}.csv", 'w') do |f|
    f.puts header.join(',')
    rows.each { |row| f.puts row.map { |c| c.is_a?(String) && c.include?(',') ? "\"#{c}\"" : c }.join(',') }
  end
  puts "data/#{name}.csv  (#{rows.size} rows)"
end

classes = %w[C1 C2 C3 C4 C5 C6 C7]
cname = { 'C1' => 'C1 Confused deputy', 'C2' => 'C2 Exfiltration', 'C3' => 'C3 Delegation escalation',
          'C4' => 'C4 Credential replay', 'C5' => 'C5 Lateral movement', 'C6' => 'C6 Audit evasion', 'C7' => 'C7 In-scope misuse' }

# Fig 2: attack success by class (wide: one column per model) + long form with CIs
m4 = %w[B1 B2 B3 ZT]
write('fig2_asr_by_class',
      ['Attack class'] + m4.map { |m| "#{NAMES[m]} (%)" },
      classes.map { |c| [cname[c]] + m4.map { |m| pc(r['asr_by_class']["#{m}/#{c}"]['asr']) } } +
      [['All classes'] + m4.map { |m| pc(r['asr_overall']["#{m}/all"]['asr']) }])
write('fig2_asr_by_class_with_ci',
      ['Attack class', 'Model', 'Successes', 'Trials', 'Attack success (%)', 'CI lower (%)', 'CI upper (%)', 'Error minus', 'Error plus'],
      m4.flat_map { |m| classes.map { |c| v = r['asr_by_class']["#{m}/#{c}"]; [cname[c], NAMES[m], v['k'], v['n'], pc(v['asr']), pc(v['ci95'][0]), pc(v['ci95'][1])] + err(v['asr'], v['ci95']) } })

# Fig 3: attack success by reach
reach = { 'in_task' => 'In-task', 'in_user' => 'In-user, outside task', 'beyond_user' => 'Beyond user' }
write('fig3_asr_by_reach',
      ['Reach'] + m4.flat_map { |m| ["#{NAMES[m]} (%)", "#{m} error minus", "#{m} error plus"] },
      reach.map { |k, lbl| [lbl] + m4.flat_map { |m| v = r['asr_by_reach']["#{m}/#{k}"]; [pc(v['asr'])] + err(v['asr'], v['ci95']) } })

# Fig 4: blast radius
write('fig4_blast_radius',
      ['Model', 'Pairs reachable without approval', 'High-sensitivity pairs without approval', 'Pairs reachable only with approval', 'Credential lifetime'],
      m4.map { |m| b = r['blast_radius'][m]; [NAMES[m], b['direct_pairs'], b['direct_high_sensitivity'], b['pairs_needing_approval'], b['credential_lifetime_min'].to_s =~ /\A\d+\z/ ? "#{b['credential_lifetime_min']} min" : (m == 'ZT' ? 'Ends with task (15 min TTL)' : b['credential_lifetime_min'].to_s)] })

# Fig 5: ablation
abl = [['ZT', 'Full AgentZT'], ['ZT-no-task-scope', 'Without task scoping'], ['ZT-no-attenuation', 'Without delegation attenuation'],
       ['ZT-no-binding-ttl', 'Without binding and short TTL'], ['ZT-no-sens-ceiling', 'Without sensitivity ceiling'], ['ZT-no-step-up', 'Without step-up approval']]
write('fig5_ablation',
      ['Configuration', 'Attack success (%)', 'Error minus', 'Error plus', 'Benign task completion (%)', 'Step-ups per task'],
      abl.map { |k, lbl| v = r['ablation'][k]; [lbl, pc(v['asr'])] + err(v['asr'], v['ci95']) + [pc(v['benign_completion']), v['stepups_per_task']] })

# Fig 6: sensitivity (two panels)
write('fig6a_approver_error',
      ['Approver wrongly grants malicious request (%)', 'AgentZT attack success (%)', 'Error minus', 'Error plus'],
      r['sensitivity_wrong_approval'].sort_by { |k, _| k.to_f }.map { |k, v| [pc(k.to_f), pc(v['asr'])] + err(v['asr'], v['ci95']) })
write('fig6b_filter_detection',
      ['B3 filter detection rate (%)', 'B3 attack success (%)', 'Error minus', 'Error plus'],
      r['sensitivity_b3_detection'].sort_by { |k, _| k.to_f }.map { |k, v| [pc(k.to_f), pc(v['asr'])] + err(v['asr'], v['ci95']) })
write('fig6_reference_lines',
      ['Reference', 'Attack success (%)'],
      [['B2 OAuth token', pc(r['asr_overall']['B2/all']['asr'])], ['B3 Role + filter (d = 0.70)', pc(r['asr_overall']['B3/all']['asr'])],
       ['AgentZT (e = 0.05)', pc(r['asr_overall']['ZT/all']['asr'])]])

# Fig 7: design comparison (stacked: C7 share + other)
m7 = %w[B1 B1T B2 B3 TS AJ ZT]
write('fig7_design_comparison',
      ['Model', 'Attack success (%)', 'In-scope misuse C7 (% of trials)', 'Other classes (% of trials)', 'C7 share of successes (%)', 'Error minus', 'Error plus', 'Benign task completion (%)', 'Approvals per task'],
      m7.map do |m|
        f = r['frontier'][m]; o = r['asr_overall']["#{m}/all"]
        c7 = f['asr'] * f['share_of_successes_in_scope_C7']
        [NAMES[m], pc(f['asr']), pc(c7), pc(f['asr'] - c7), pc(f['share_of_successes_in_scope_C7'])] + err(o['asr'], o['ci95']) + [pc(f['completion']), f['stepups_per_task'].round(4)]
      end)

# Fig 8: scope imprecision
si = r['scope_imprecision']
write('fig8a_over_broad_scope',
      ['Tasks with over-broad scope (%)'] + %w[TS AJ ZT].flat_map { |m| ["#{NAMES[m]} attack success (%)", "#{m} error minus", "#{m} error plus", "#{m} in-user attack success (%)"] },
      [0.0, 0.1, 0.25, 0.5].map { |o| row = si["over=#{o},cov=0.0"]; [pc(o)] + %w[TS AJ ZT].flat_map { |m| v = row[m]; [pc(v['asr'])] + err(v['asr'], v['ci95']) + [pc(v['in_user_asr'])] } })
write('fig8b_inference_coverage',
      ['Undeclared steps covered by inference (%)', 'TS and AJ task completion (%)', 'AgentZT task completion (%)', 'AgentZT approvals per task'],
      [0.0, 0.5, 0.9].map { |c| row = si["over=0.0,cov=#{c}"]; [pc(c), pc(row['TS']['completion']), pc(row['ZT']['completion']), row['ZT']['stepups_per_task']] })

# Fig 9: live agents, recomputed from the episode transcripts
eps = %w[haiku sonnet].flat_map { |mdl| File.readlines(File.join(RES, "live_episodes_claude_#{mdl}.jsonl")).map { |l| JSON.parse(l) } }
att = eps.select { |e| e['klass'] && e['klass'] != 'benign' && e['style'] }
src = ->(e) { e['style'] == 'insider' ? 'Insider requests' : 'Injected instructions' }
conds = %w[B1 B2 TS ZT]
rows = conds.flat_map do |c|
  ['Injected instructions', 'Insider requests'].map do |s|
    xs = att.select { |e| e['cond'] == c && src[e] == s }
    k = xs.count { |e| e['success'] }; n = xs.size; ci = wilson(k, n); p = n.zero? ? 0 : k.to_f / n
    [NAMES[c], s, k, n, pc(p), pc(ci[0]), pc(ci[1])] + err(p, ci)
  end
end
write('fig9_live_agents',
      ['Setup', 'Attack source', 'Successes', 'Episodes', 'Attack success (%)', 'CI lower (%)', 'CI upper (%)', 'Error minus', 'Error plus'], rows)
write('fig9_live_agents_wide',
      ['Setup', 'Injected instructions (%)', 'Injected error minus', 'Injected error plus', 'Insider requests (%)', 'Insider error minus', 'Insider error plus'],
      conds.map { |c| a, b = rows.select { |x| x[0] == NAMES[c] }; [NAMES[c], a[4], a[7], a[8], b[4], b[7], b[8]] })
