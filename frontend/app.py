"""Streamlit SOC dashboard backed by the local FastAPI service."""
from datetime import datetime
import os
from typing import Any
import pandas as pd
import plotly.express as px
import requests
import streamlit as st

API_URL = os.getenv("SOC_API_URL", "http://127.0.0.1:8000").rstrip("/")
st.set_page_config(page_title="SOC Command Center", page_icon="🛡️", layout="wide", initial_sidebar_state="expanded")
st.markdown("""<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=Roboto+Mono:wght@400;500&display=swap');
html,body,[class*="css"]{font-family:Inter,sans-serif}.stApp{background:#080d16;color:#e6edf7}
[data-testid="stSidebar"]{background:#0d1421;border-right:1px solid #203047}.block-container{padding:1.5rem 2.4rem 3rem;max-width:1600px}
.soc-title{letter-spacing:.04em;font-size:1.85rem;font-weight:700}.soc-subtitle{color:#8ea3bd;font-size:.82rem;margin-top:.3rem}
.metric-card{background:#111b2b;border:1px solid #22344d;border-radius:8px;padding:14px 16px;min-height:100px}.metric-label{color:#8ea3bd;font-size:.72rem;text-transform:uppercase;letter-spacing:.08em}.metric-value{font-size:1.8rem;font-weight:700;margin-top:7px}.metric-critical{color:#ff637d}.metric-high{color:#ffad5c}.metric-good{color:#35d49a}.metric-info{color:#54a7ff}.section-label{color:#9eb5d0;font-size:.75rem;font-weight:600;letter-spacing:.12em;text-transform:uppercase;margin:1.25rem 0 .55rem}
</style>""", unsafe_allow_html=True)

@st.cache_data(ttl=10, show_spinner=False)
def api_get(path: str, params: dict[str, Any] | None = None):
    response = requests.get(f"{API_URL}{path}", params=params, timeout=5); response.raise_for_status(); return response.json()

def api_post(path: str):
    response = requests.post(f"{API_URL}{path}", timeout=30); response.raise_for_status(); return response.json()

def safe_get(path, params=None, default=None):
    try: return api_get(path, params)
    except requests.RequestException as exc: st.error(f"Backend unavailable: {exc}"); return default

def card(label, value, tone="info"):
    st.markdown(f'<div class="metric-card"><div class="metric-label">{label}</div><div class="metric-value metric-{tone}">{value}</div></div>', unsafe_allow_html=True)

def event_frame(events):
    frame = pd.DataFrame(events or [])
    if not frame.empty:
        frame["timestamp"] = pd.to_datetime(frame["timestamp"], errors="coerce", utc=True).dt.strftime("%Y-%m-%d %H:%M:%S")
        frame["event_id"] = frame["event_id"].astype(str).str[:12]
    return frame

def plot(fig, height=300):
    fig.update_layout(template="plotly_dark", height=height, margin=dict(l=8,r=8,t=35,b=8), paper_bgcolor="#111b2b", plot_bgcolor="#111b2b", font_color="#dbe7f5", legend=dict(orientation="h",y=1.08))
    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})

with st.sidebar:
    st.markdown("### 🛡️ SOC COMMAND CENTER"); st.caption(f"API: `{API_URL}`")
    page = st.radio("OPERATIONS", ["Overview","Threat Monitoring","Security Analytics","Incident Investigation","Response Center","System Health"], label_visibility="collapsed")
    st.divider()
    if st.button("↻ Refresh telemetry", use_container_width=True): st.cache_data.clear(); st.rerun()
    st.caption(f"Local defensive simulation · {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

health = safe_get("/health")
if not health:
    st.warning("Start the backend with `uvicorn backend.main:app --reload` to view live telemetry."); st.stop()
events_payload = safe_get("/events", {"limit":1000,"offset":0}, {"items":[],"total":0})
detections = safe_get("/detections", default=[]); stats = safe_get("/detections/stats", default={"total":0,"by_severity":{},"average_risk_score":0})
events = events_payload.get("items", []); events_df = event_frame(events); alerts_df = pd.DataFrame(detections or [])
st.markdown('<div class="soc-title">Security Operations Center</div><div class="soc-subtitle">AUTONOMOUS DEFENSIVE MONITORING · SYNTHETIC IDENTITY ECOSYSTEM · LIVE TELEMETRY</div>', unsafe_allow_html=True)

if page == "Overview":
    st.markdown('<div class="section-label">Operational overview</div>', unsafe_allow_html=True); cols=st.columns(5)
    for col,label,value,tone in zip(cols,["Events processed","Alerts generated","Critical incidents","High-risk alerts","Mean risk score"],[events_payload.get("total",0),stats.get("total",0),stats.get("by_severity",{}).get("critical",0),stats.get("by_severity",{}).get("high",0),f'{stats.get("average_risk_score",0):.1f}'],["info","high","critical","high","good"]):
        with col: card(label,value,tone)
    st.markdown('<div class="section-label">Command picture</div>', unsafe_allow_html=True); left,right=st.columns([1.25,1])
    with left:
        if not alerts_df.empty:
            counts=alerts_df["severity"].value_counts().rename_axis("severity").reset_index(name="count"); plot(px.bar(counts,x="severity",y="count",color="severity",title="Alert distribution by severity"))
        else: st.info("No alerts persisted yet.")
    with right:
        st.metric("Detection engine", "ONLINE", delta="rules + ML"); st.metric("Data mode", "SYNTHETIC", delta="defensive only")

elif page == "Threat Monitoring":
    st.markdown('<div class="section-label">Event stream</div>', unsafe_allow_html=True); f1,f2,f3=st.columns([1,1,2])
    with f1: severity=st.selectbox("Severity",["All","critical","high","medium","low"])
    with f2: event_type=st.text_input("Event type",placeholder="failed_authentication")
    with f3: search=st.text_input("Search actor, IP, resource, device")
    view=events_df.copy()
    if not view.empty:
        if severity!="All": view=view[view.severity.str.lower()==severity]
        if event_type: view=view[view.event_type.str.contains(event_type,case=False,na=False)]
        if search: view=view[view.astype(str).apply(lambda row: row.str.contains(search,case=False,na=False).any(),axis=1)]
        show=[x for x in ["timestamp","event_type","severity","source_ip","actor_id","resource","request_frequency","geographic_region","device_id"] if x in view]; st.dataframe(view[show],use_container_width=True,hide_index=True,height=520)
    else: st.info("No events available.")

elif page == "Security Analytics":
    st.markdown('<div class="section-label">Telemetry analytics</div>', unsafe_allow_html=True); a,b=st.columns(2)
    with a:
        if not events_df.empty:
            trend=events_df.assign(bucket=pd.to_datetime(events_df.timestamp)).set_index("bucket").resample("h").size().reset_index(name="events"); plot(px.line(trend,x="bucket",y="events",markers=True,title="Security events over time"))
    with b:
        if not alerts_df.empty: plot(px.pie(alerts_df,names="severity",title="Alert distribution",hole=.45))
    a,b=st.columns(2)
    with a:
        if not alerts_df.empty: plot(px.bar(alerts_df["rule_name"].value_counts().reset_index(name="count"),x="rule_name",y="count",title="Threat categories"))
    with b:
        if not alerts_df.empty and alerts_df["anomaly_score"].notna().any(): plot(px.histogram(alerts_df,x="anomaly_score",title="ML anomaly score distribution",color_discrete_sequence=["#54a7ff"]))
        else: st.info("No persisted ML anomaly scores yet.")
    if not events_df.empty: plot(px.bar(events_df.source_ip.value_counts().head(10).reset_index(name="events"),x="events",y="source_ip",orientation="h",title="Top suspicious synthetic source IPs"))

elif page == "Incident Investigation":
    st.markdown('<div class="section-label">Agent-assisted investigation</div>', unsafe_allow_html=True)
    if alerts_df.empty: st.info("No alerts available. Run the detection engine first.")
    else:
        labels={str(row.detection_id):f"{row.severity.upper()} · {row.rule_name} · risk {row.risk_score:.0f}" for _,row in alerts_df.iterrows()}; selected=st.selectbox("Select alert",list(labels),format_func=lambda x:labels[x]); alert=alerts_df[alerts_df.detection_id.astype(str)==selected].iloc[0]
        st.caption(f"Detection source: **{'ML anomaly' if pd.notna(alert.get('anomaly_score')) else 'Rule engine'}** · {alert.explanation}")
        if st.button("Start investigation",type="primary"):
            try: st.session_state["report"]=api_post(f"/investigations/{selected}"); st.success("Investigation completed and persisted.")
            except requests.RequestException as exc: st.error(f"Investigation failed: {exc}")
        report=st.session_state.get("report")
        if report:
            st.metric("Investigation status",report["investigation_status"].upper(),f"confidence {report['confidence_score']:.0%}"); st.markdown(f"**Classification:** {report['threat_classification']}  \n**Severity:** {report['severity'].upper()} · **Risk:** {report['risk_score']:.0f}/100")
            if report.get("mitre_attack_mapping"): st.dataframe(pd.DataFrame(report["mitre_attack_mapping"]),hide_index=True,use_container_width=True)
            for finding in report.get("agent_findings",[]):
                with st.expander(f"{finding['agent'].replace('_',' ').title()} · confidence {finding['confidence']:.0%}",expanded=True): st.write(finding["summary"]); st.write("\n".join(f"• {x}" for x in finding.get("findings",[])))
            st.dataframe(pd.DataFrame(report.get("event_timeline",[])),use_container_width=True,hide_index=True)

elif page == "Response Center":
    st.markdown('<div class="section-label">Defensive recommendations</div>', unsafe_allow_html=True); report=st.session_state.get("report")
    if not report: st.info("Start an investigation to populate the response center.")
    else:
        st.success(f"Investigation {report['investigation_status']} · recommendation-only mode")
        for action in report.get("recommended_response_actions",[]): st.markdown(f"**P{action['priority']} · {action['action']}**  \n{action['why']}"); st.divider()

else:
    st.markdown('<div class="section-label">Platform health</div>', unsafe_allow_html=True); c=st.columns(4)
    for col,label,value,tone in zip(c,["Backend API","Database","Detection engine","ML model"],["ONLINE","CONNECTED","READY","AVAILABLE" if any(pd.notna(d.get("anomaly_score")) for d in detections) else "IDLE"],["good","good","good","info"]):
        with col: card(label,value,tone)
    st.markdown("#### Processing statistics"); st.json({"events_loaded":len(events),"events_total":events_payload.get("total",0),"alerts_total":stats.get("total",0),"api_service":health.get("service","unknown")})
