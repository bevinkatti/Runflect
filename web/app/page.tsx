import Link from "next/link";
import { Activity, ArrowDownRight, ArrowRight, Check, PackageSearch, ScanSearch, ShieldCheck, Workflow } from "lucide-react";
import { Brand } from "@/components/Brand";
import { Reveal } from "@/components/Reveal";

function TraceIllustration() {
  return (
    <div className="visual-frame" aria-label="Illustrative agent execution trace showing a policy check, a tool call, and recorded evidence">
      <div className="visual-top"><span>RUN / TRACE VIEW</span><span className="visual-live"><i className="pulse-dot" /> EVIDENCE CAPTURED</span></div>
      <div className="trace-visual">
        <svg className="trace-lines" viewBox="0 0 560 300" preserveAspectRatio="none" aria-hidden="true">
          <path d="M280 62 V102 C280 118 145 116 145 145 V173" />
          <path d="M280 102 C280 118 415 116 415 145 V173" />
        </svg>
        <div className="trace-grid">
          <div className="trace-node node-root"><div className="node-label"><span>support-answer</span><span className="node-kind">RUN · ROOT</span></div><div className="node-sub"><span className="node-status">●</span> Completed<span className="node-duration">184 ms</span></div></div>
          <div className="trace-node node-tool"><div className="node-label"><span>policy.check</span><span className="node-kind">GUARD</span></div><div className="node-sub"><span className="node-status">●</span> allow · lookup<span className="node-duration">1.2 ms</span></div></div>
          <div className="trace-node node-denied"><div className="node-label"><span>delete_record</span><span className="node-kind">TOOL</span></div><div className="node-sub"><span className="node-status-denied">●</span> denied · no execution<span className="node-duration">0.8 ms</span></div></div>
        </div>
        <p className="visual-caption">Illustrative execution · values are not live user data</p>
      </div>
    </div>
  );
}

export default function LandingPage() {
  return (
    <div className="landing-wrap">
      <header className="site-header">
        <Brand />
        <nav className="site-links" aria-label="Main navigation"><a href="#capabilities">Capabilities</a><a href="#workflow">Workflow</a><a href="#install">Get started</a></nav>
        <div className="site-actions"><a className="github-link" href="#workflow">How it works</a><Link href="/dashboard" className="button button-primary">Open local app <ArrowRight size={15} /></Link></div>
      </header>

      <main>
        <section className="hero">
          <div>
            <span className="eyebrow"><i className="eyebrow-mark" /> Agent reliability · local first</span>
            <h1>Turn agent execution into <span>actionable evidence.</span></h1>
            <p className="hero-copy">Trace what your agents did. Enforce which tools they can use. Review every decision against a durable record.</p>
            <div className="hero-buttons"><Link href="/dashboard" className="button button-primary">Explore the local app <ArrowRight size={15} /></Link><a href="#install" className="button button-quiet">Start with Python <ArrowDownRight size={15} /></a></div>
            <div className="hero-meta"><span><Check size={12} className="meta-check" /> Python SDK</span><span><Check size={12} className="meta-check" /> SQLite backed</span><span><Check size={12} className="meta-check" /> No hosted service</span></div>
          </div>
          <TraceIllustration />
        </section>

        <section className="section section-rule" id="capabilities">
          <Reveal>
            <div className="section-heading"><div><span className="section-kicker">Built for the tool boundary</span><h2>Make agent behavior easier to inspect and govern.</h2></div><p>Runflect turns the parts of an agent workflow you can observe into structured, local evidence.</p></div>
          </Reveal>
          <div className="feature-grid">
            <Reveal className="feature-card"><Activity size={20} className="feature-icon" /><h3>Execution traces</h3><p>Record runs and nested spans with timing, outcomes, and parent-child links in SQLite.</p></Reveal>
            <Reveal className="feature-card"><ShieldCheck size={20} className="feature-icon" /><h3>Tool policy</h3><p>Allow, deny, or require approval at a wrapped tool boundary before side effects occur.</p></Reveal>
            <Reveal className="feature-card"><ScanSearch size={20} className="feature-icon" /><h3>Offline evaluation</h3><p>Compare strict policy revisions against scenario suites without invoking tools.</p></Reveal>
            <Reveal className="feature-card"><Workflow size={20} className="feature-icon" /><h3>Open integrations</h3><p>Connect LangGraph tracing and explicitly export recorded traces through OpenTelemetry.</p></Reveal>
            <Reveal className="feature-card"><PackageSearch size={20} className="feature-icon" /><h3>Repository evidence</h3><p>Inventory supported manifests and report explainable static configuration findings locally.</p></Reveal>
          </div>
        </section>

        <section className="section section-rule" id="workflow">
          <div className="workflow">
            <Reveal className="workflow-copy"><span className="section-kicker">A small, inspectable path</span><h2>From tool call to durable evidence.</h2><p>Wrap the operation you need to govern. Runflect writes a policy decision before the permitted call, records the observed execution, and keeps audit events separate from trace payloads.</p>
              <div className="workflow-steps">
                <div className="workflow-step"><span className="step-number">01</span><div><strong>Instrument</strong><small>Capture runs and nested operations</small></div></div>
                <div className="workflow-step"><span className="step-number">02</span><div><strong>Decide</strong><small>Apply explicit tool rules</small></div></div>
                <div className="workflow-step"><span className="step-number">03</span><div><strong>Audit</strong><small>Persist decision and outcome</small></div></div>
                <div className="workflow-step"><span className="step-number">04</span><div><strong>Inspect</strong><small>Review local traces and reports</small></div></div>
              </div>
            </Reveal>
            <Reveal className="architecture-card"><h3>Local by design</h3><p>One Python process, one SQLite file, a read-only local web view.</p>
              <div className="architecture-flow"><div className="architecture-box"><strong>Agent code</strong><small>instrumented</small></div><span className="flow-arrow">→</span><div className="architecture-box"><strong>ToolGuard</strong><small>policy boundary</small></div><span className="flow-arrow">→</span><div className="architecture-box"><strong>SQLite</strong><small>runs + audit</small></div></div>
              <div className="arch-foot">WEB UI · LOOPBACK ONLY · READ ONLY</div>
            </Reveal>
          </div>
        </section>

        <section className="section section-rule" id="install">
          <div className="install-panel">
            <div className="install-copy"><span className="section-kicker">Begin with the SDK</span><h2>Start small. Keep the evidence.</h2><p>Install the dependency-free Python core and record your first local execution. Optional framework integrations stay separate.</p><Link href="/dashboard" className="panel-link">Open the local app <ArrowRight size={13} /></Link></div>
            <div className="terminal" aria-label="Installation and quickstart commands"><div className="terminal-lines"><div className="terminal-comment"># clone the source checkout; PyPI release is pending</div><div><span className="terminal-prompt">$</span><span className="terminal-accent">git clone https://github.com/bevinkatti/Runflect.git</span></div><div><span className="terminal-prompt">$</span>cd Runflect</div><div><span className="terminal-prompt">$</span>python -m pip install -e .</div><div><span className="terminal-prompt">$</span>python examples/quickstart.py</div><div><span className="terminal-prompt">$</span>runflect list</div><div className="terminal-comment"># optional from the checkout: pip install -e &quot;.[web]&quot;</div></div></div>
          </div>
        </section>

        <section className="section" aria-label="Try Runflect locally"><div className="cta"><div><h2>Bring your own execution evidence.</h2><p>The app reads your local database and reports. It never invents run activity.</p></div><Link href="/dashboard" className="button button-primary">Open workspace <ArrowRight size={15} /></Link></div></section>
      </main>
      <footer className="site-footer"><Brand /><div>Local agent evidence · early developer preview</div><div className="footer-links"><a href="#capabilities">Capabilities</a><a href="#install">Quickstart</a><Link href="/dashboard">Workspace</Link></div></footer>
    </div>
  );
}
