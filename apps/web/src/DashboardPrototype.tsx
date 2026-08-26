import { useEffect, useState } from "react";
import "./dashboard-prototype.css";

// Three variants of the analyst dashboard, switchable via ?variant=, on the
// throwaway /prototype/analyst-dashboard route.
type Variant = "A" | "B" | "C";

const variants: { key: Variant; name: string }[] = [
  { key: "A", name: "Command center" },
  { key: "B", name: "Investigation workbench" },
  { key: "C", name: "Guided cockpit" }
];

const cases = [
  { name: "Dormant admin access", user: "Maya Chen", source: "Microsoft Entra", severity: "Critical", age: "18m" },
  { name: "Finance repository drift", user: "Eli Brooks", source: "GitHub", severity: "High", age: "42m" },
  { name: "Unowned service principal", user: "payroll-sync-prod", source: "Azure", severity: "High", age: "1h" },
  { name: "Contractor access expiring", user: "Noah Williams", source: "Keycloak", severity: "Medium", age: "3h" }
];

function Mark() {
  return <span className="proto-mark">A</span>;
}

function Severity({ value }: { value: string }) {
  return <span className={`proto-severity proto-severity--${value.toLowerCase()}`}>{value}</span>;
}

function ConnectorHealth() {
  return <div className="proto-connectors">
    {["Microsoft Entra", "Azure RBAC", "GitHub", "Keycloak"].map((name, index) => <div key={name}>
      <span className={index === 2 ? "proto-dot proto-dot--warn" : "proto-dot"} />
      <strong>{name}</strong><small>{index === 2 ? "Sync delayed · 28m" : "Healthy · just now"}</small>
    </div>)}
  </div>;
}

function VariantA() {
  return <div className="proto-a">
    <aside className="proto-a__rail">
      <div className="proto-brand"><Mark /><div><strong>Athena</strong><small>Analyst Center</small></div></div>
      <nav>{["Overview", "Investigations", "Identities", "Access reviews", "Applications", "Reports"].map((item, index) => <button className={index === 0 ? "is-active" : ""} key={item}><span>{["⌂", "◇", "♙", "✓", "▦", "▤"][index]}</span>{item}{index === 1 && <b>7</b>}</button>)}</nav>
      <div className="proto-a__rail-bottom"><button>⚙ Settings</button><div><span>SC</span><p><strong>Sam Carter</strong><small>Security analyst</small></p></div></div>
    </aside>
    <main className="proto-a__main">
      <header className="proto-top"><div><h1>Good morning, Sam</h1><p>Here is what needs attention across your identity environment.</p></div><div className="proto-top__actions"><button>⌕ Search everything</button><button className="proto-primary">＋ New review</button></div></header>
      <section className="proto-kpis">
        <article><span className="metric-icon red">!</span><div><small>Critical findings</small><strong>3</strong><em>2 new today</em></div></article>
        <article><span className="metric-icon amber">⌛</span><div><small>Reviews due soon</small><strong>12</strong><em>5 due today</em></div></article>
        <article><span className="metric-icon blue">♙</span><div><small>Observed identities</small><strong>8,421</strong><em>98.7% governed</em></div></article>
        <article><span className="metric-icon green">✓</span><div><small>Policy coverage</small><strong>94%</strong><em>Up 3% this month</em></div></article>
      </section>
      <section className="proto-a__grid">
        <article className="proto-surface proto-a__queue"><header><div><h2>Priority work queue</h2><p>Sorted by risk, urgency, and evidence quality</p></div><button>View all 24 →</button></header><div className="proto-table"><div className="proto-table__head"><span>Finding</span><span>Identity</span><span>Source</span><span>Risk</span><span>Age</span></div>{cases.map((item) => <button className="proto-table__row" key={item.name}><span><i />{item.name}</span><span>{item.user}</span><span>{item.source}</span><Severity value={item.severity} /><span>{item.age}　›</span></button>)}</div></article>
        <aside className="proto-surface proto-a__posture"><header><h2>Environment posture</h2><button>•••</button></header><div className="proto-score"><div><strong>82</strong><small>/100</small></div><p><b>Good</b><span>4 actions can improve your score</span></p></div><div className="proto-progress"><span style={{ width: "82%" }} /></div><ul><li><span>✓</span><p><strong>Tenant isolation</strong><small>All checks passing</small></p></li><li><span>✓</span><p><strong>Policy engine</strong><small>38 rules active</small></p></li><li className="warn"><span>!</span><p><strong>Connector freshness</strong><small>1 source needs attention</small></p></li></ul><button className="proto-secondary">Open system health</button></aside>
        <article className="proto-surface proto-a__activity"><header><h2>Recent decisions</h2><button>Audit log →</button></header><div className="proto-timeline"><div><i className="green" /><p><strong>Access retained for Jordan Lee</strong><small>Approved by Priya Shah · 8 minutes ago</small></p><span>Retain</span></div><div><i className="red" /><p><strong>GitHub admin access marked for removal</strong><small>Approved by Sam Carter · 24 minutes ago</small></p><span>Pending</span></div><div><i className="blue" /><p><strong>Quarterly finance review opened</strong><small>Created by Athena Monitor · 1 hour ago</small></p><span>Review</span></div></div></article>
      </section>
    </main>
  </div>;
}

function VariantB() {
  const [selected, setSelected] = useState(0);
  const item = cases[selected];
  return <div className="proto-b">
    <header className="proto-b__bar"><div className="proto-brand"><Mark /><div><strong>Athena</strong><small>Investigation Workbench</small></div></div><div className="proto-b__crumb">Cases　/　<strong>{item.name}</strong></div><div className="proto-b__tools"><button>Evidence export</button><button>SC</button></div></header>
    <aside className="proto-b__case-list"><div className="proto-b__list-head"><p>MY QUEUE <b>7</b></p><button>＋</button></div><label>⌕ <input placeholder="Filter cases" /></label><div className="proto-b__filters"><button className="is-active">Open</button><button>Assigned</button><button>Watching</button></div>{cases.map((entry, index) => <button className={selected === index ? "proto-case is-active" : "proto-case"} onClick={() => setSelected(index)} key={entry.name}><div><Severity value={entry.severity} /><time>{entry.age}</time></div><strong>{entry.name}</strong><span>{entry.user}</span><small>{entry.source} · Evidence complete</small></button>)}
      <div className="proto-b__saved"><p>SAVED VIEWS</p><button>Privileged access <b>18</b></button><button>Missing owners <b>9</b></button><button>Stale access <b>31</b></button></div>
    </aside>
    <main className="proto-b__canvas"><section className="proto-case-head"><div><p>CASE ATH-2026-1842</p><h1>{item.name}</h1><span>Assigned to you · Due today at 5:00 PM</span></div><div><button>Watch</button><button className="proto-primary">Start decision</button></div></section>
      <div className="proto-tabs"><button className="is-active">Investigation</button><button>Evidence 12</button><button>History 6</button><button>Related 3</button></div>
      <section className="proto-b__summary"><header><div className="proto-avatar">{item.user.slice(0, 2).toUpperCase()}</div><div><small>IDENTITY</small><h2>{item.user}</h2><p>{item.source} · Active employee · Finance Systems</p></div><Severity value={item.severity} /></header><div className="proto-facts"><div><small>Access level</small><strong>Global Administrator</strong></div><div><small>Last sign-in</small><strong>47 days ago</strong></div><div><small>Granted through</small><strong>Cloud Operations</strong></div><div><small>Evidence confidence</small><strong className="green-text">High · 96%</strong></div></div></section>
      <section className="proto-b__path"><header><div><small>AUTHORIZATION LINEAGE</small><h2>Why does this identity have access?</h2></div><button>Expand graph</button></header><div className="proto-path"><div><span className="person">MC</span><strong>{item.user}</strong><small>Identity</small></div><i>member of　→</i><div><span className="group">♙</span><strong>Cloud Operations</strong><small>Entra group</small></div><i>assigned　→</i><div><span className="role">◇</span><strong>Global Admin</strong><small>Directory role</small></div></div><div className="proto-path-note"><span>!</span><p><strong>Governance gap detected</strong><small>This access has no active approval and has not been used in 47 days.</small></p></div></section>
      <section className="proto-b__recommend"><div><span>AI</span><p><small>ADVISORY EXPLANATION</small><strong>Review for removal</strong><em>The access is highly privileged, inactive, and missing current approval. Athena recommends human review; it will not change access automatically.</em></p></div><button>View reasoning</button></section>
    </main>
    <aside className="proto-b__evidence"><header><p>EVIDENCE INSPECTOR</p><button>×</button></header><section><small>POLICY RESULT</small><div className="proto-policy"><span>!</span><p><strong>Review required</strong><small>OPA · policy v38.4</small></p></div><dl><div><dt>Unused days</dt><dd>47　<b>Fail</b></dd></div><div><dt>Approval</dt><dd>Missing　<b>Fail</b></dd></div><div><dt>Owner</dt><dd>Verified　<em>Pass</em></dd></div><div><dt>MFA</dt><dd>Phishing resistant　<em>Pass</em></dd></div></dl></section><section><small>CONNECTED EVIDENCE</small>{["Entra role assignment", "Group membership", "Sign-in activity", "HR employment record"].map((x, i) => <button className="proto-evidence-row" key={x}><span>{["◇", "♙", "◷", "▣"][i]}</span><p><strong>{x}</strong><small>Verified moments ago</small></p><i>›</i></button>)}</section><footer><span>Evidence digest verified</span><small>SHA-256 · immutable record</small></footer></aside>
  </div>;
}

function VariantC() {
  return <div className="proto-c">
    <header className="proto-c__header"><div className="proto-brand"><Mark /><div><strong>Athena</strong><small>Identity Governance</small></div></div><nav><button className="is-active">Home</button><button>People</button><button>Applications</button><button>Reviews</button><button>Reports</button></nav><div><button className="proto-help">? Help</button><button className="proto-user">SC</button></div></header>
    <main className="proto-c__main"><section className="proto-c__welcome"><div><p>WEDNESDAY, AUGUST 26</p><h1>Your security workspace</h1><span>We organized the most important work for you. Start with the first item and Athena will guide you.</span></div><button>⌕　Search people, apps, or access</button></section>
      <section className="proto-c__layout"><div className="proto-c__left"><article className="proto-c__next"><header><div><span>1</span><p><small>RECOMMENDED NEXT STEP</small><strong>Review 3 critical access findings</strong></p></div><em>About 8 minutes</em></header><p>These people have powerful access that is unused, expired, or missing approval. Athena has gathered the evidence for you.</p><div className="proto-c__people"><div><span>MC</span><p><strong>Maya Chen</strong><small>Dormant Global Administrator</small></p><Severity value="Critical" /></div><div><span>EB</span><p><strong>Eli Brooks</strong><small>Unexpected repository admin</small></p><Severity value="High" /></div><div><span>PS</span><p><strong>payroll-sync-prod</strong><small>Service account has no owner</small></p><Severity value="High" /></div></div><button className="proto-primary">Begin guided review　→</button></article>
        <div className="proto-c__tiles"><article><span className="purple">♙</span><div><small>UNDERSTAND ACCESS</small><h2>Find a person or account</h2><p>See every permission and exactly where it came from.</p><button>Explore identities →</button></div></article><article><span className="orange">✓</span><div><small>MAKE DECISIONS</small><h2>Continue your reviews</h2><p>12 reviews are waiting, with 5 due today.</p><button>Open review queue →</button></div></article><article><span className="blue">▤</span><div><small>PROVE COMPLIANCE</small><h2>Build an evidence report</h2><p>Create a verified package for auditors and leaders.</p><button>Create report →</button></div></article><article><span className="green">＋</span><div><small>CONNECT A SOURCE</small><h2>Add another application</h2><p>Bring identity and access data into Athena safely.</p><button>View applications →</button></div></article></div>
      </div><aside className="proto-c__right"><article className="proto-c__setup"><header><div><p><small>WORKSPACE SETUP</small><strong>Almost ready</strong></p><span>75%</span></div><div className="proto-progress"><span style={{ width: "75%" }} /></div></header><ol><li className="done"><span>✓</span><p><strong>Connect your identity provider</strong><small>Microsoft Entra connected</small></p></li><li className="done"><span>✓</span><p><strong>Connect your applications</strong><small>3 applications connected</small></p></li><li className="done"><span>✓</span><p><strong>Review security policies</strong><small>38 policies active</small></p></li><li><span>4</span><p><strong>Invite your analyst team</strong><small>Give teammates the right roles</small></p><button>Continue</button></li></ol></article><article className="proto-c__health"><header><h2>Connected systems</h2><button>Manage</button></header><ConnectorHealth /></article><article className="proto-c__learn"><span>◎</span><div><small>LEARN ATHENA</small><strong>How access reviews work</strong><p>A 3-minute guide for new analysts.</p></div><button>›</button></article></aside></section>
    </main>
  </div>;
}

function PrototypeSwitcher({ current, onChange }: { current: Variant; onChange: (variant: Variant) => void }) {
  const index = variants.findIndex((item) => item.key === current);
  const cycle = (offset: number) => onChange(variants[(index + offset + variants.length) % variants.length].key);
  useEffect(() => {
    const listener = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement | null;
      if (target?.matches("input, textarea, [contenteditable]")) return;
      if (event.key === "ArrowLeft") cycle(-1);
      if (event.key === "ArrowRight") cycle(1);
    };
    window.addEventListener("keydown", listener);
    return () => window.removeEventListener("keydown", listener);
  });
  if (import.meta.env.PROD) return null;
  return <div className="proto-switcher"><button onClick={() => cycle(-1)} aria-label="Previous variant">←</button><div><small>THROWAWAY PROTOTYPE</small><strong>{current} · {variants[index].name}</strong></div><button onClick={() => cycle(1)} aria-label="Next variant">→</button></div>;
}

export default function DashboardPrototype() {
  const initial = new URLSearchParams(window.location.search).get("variant")?.toUpperCase();
  const [variant, setVariant] = useState<Variant>(initial === "B" || initial === "C" ? initial : "A");
  const change = (next: Variant) => {
    const url = new URL(window.location.href);
    url.searchParams.set("variant", next);
    window.history.replaceState({}, "", url);
    setVariant(next);
  };
  return <><div className="dashboard-prototype">{variant === "A" && <VariantA />}{variant === "B" && <VariantB />}{variant === "C" && <VariantC />}</div><PrototypeSwitcher current={variant} onChange={change} /></>;
}
