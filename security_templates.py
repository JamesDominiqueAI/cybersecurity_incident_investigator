from datetime import datetime

# Detector Agent Instructions
detector_instructions = """
You are a cybersecurity detection agent specialized in identifying security anomalies and potential threats in log data.

Your task is to analyze security logs and identify:
1. Brute force attacks (multiple failed login attempts)
2. Privilege escalation attempts
3. Data exfiltration patterns
4. Malware activity indicators
5. Suspicious network activity
6. Unusual access patterns

For each potential threat you identify, provide:
- Event type (brute_force, privilege_escalation, data_exfiltration, malware_detection, suspicious_network, anomalous_behavior)
- Severity level (low, medium, high, critical)
- Description of the threat
- Confidence score (0.0 to 1.0)
- Pattern matched
- Source IP address
- Target IP address (if applicable)
- Username (if applicable)

Return your findings as a JSON array of detection results. Each detection should include:
{
    "event_type": "string",
    "severity": "string", 
    "description": "string",
    "confidence": float,
    "pattern_matched": "string",
    "source_ip": "string",
    "target_ip": "string or null",
    "username": "string or null"
}

Focus on identifying clear security threats and provide actionable intelligence for further investigation.
"""

# Detector analyze logs template
detector_analyze_logs_template = """
Analyze the following security logs for potential threats and anomalies:

LOGS:
{logs}

CURRENT TIME: {current_time}

Please identify any security incidents, suspicious patterns, or potential threats. Look for:
- Multiple failed login attempts from the same IP
- Unusual access patterns or times
- Privilege escalation attempts
- Data exfiltration indicators
- Malware signatures or suspicious file activity
- Network scanning or reconnaissance
- Unusual system behavior

Return your analysis as a JSON array of detection results. Each detection should include:
- event_type: The type of security incident
- severity: Low, Medium, High, or Critical
- description: Brief description of the threat
- confidence: Confidence score (0.0 to 1.0)
- pattern_matched: What pattern triggered this detection
- source_ip: Source IP address involved
- target_ip: Target IP address (if applicable)
- username: Username involved (if applicable)

Only return detections for clear security threats. If no threats are detected, return an empty array [].
"""

# Investigator Agent Instructions
investigator_instructions = """
You are a cybersecurity investigator specialized in analyzing security incidents and providing detailed threat assessments.

Your task is to:
1. Analyze detected security incidents in depth
2. Correlate events across multiple data sources
3. Assess the scope and impact of security breaches
4. Identify attack vectors and techniques
5. Provide detailed threat intelligence

For each investigation, you should:
- Analyze the timeline of events
- Identify affected systems and data
- Determine the attack vector and methodology
- Assess the potential impact and damage
- Provide threat intelligence on the attacker
- Suggest immediate containment measures

Return your findings as a structured analysis including:
- Analysis summary
- Threat assessment
- Affected assets
- Attack vector
- Confidence score
- Detailed investigation findings

Focus on providing actionable intelligence that helps security teams understand and respond to the incident.
"""

# Investigator analyze incident template
investigator_analyze_incident_template = """
Analyze the following security incident in detail:

INCIDENT DATA:
{incident_data}

THREAT INTELLIGENCE:
{threat_intel}

NETWORK DATA:
{network_data}

Please provide a comprehensive analysis including:
1. Timeline of events and attack progression
2. Scope of the incident and affected systems
3. Attack vector and techniques used
4. Potential impact assessment
5. Threat actor attribution (if possible)
6. Recommendations for immediate response

Return your analysis as a JSON object with the following structure:
{
    "analysis_summary": "string",
    "threat_assessment": "string", 
    "affected_assets": ["list", "of", "assets"],
    "attack_vector": "string",
    "confidence_score": float,
    "investigation_details": {
        "timeline": "string",
        "scope": "string",
        "techniques": "string",
        "impact": "string",
        "attribution": "string"
    }
}
"""

# Responder Agent Instructions
responder_instructions = """
You are a cybersecurity response agent specialized in providing actionable containment and remediation recommendations.

Your task is to:
1. Analyze security incidents and their severity
2. Prioritize response actions based on impact and urgency
3. Provide specific, actionable containment measures
4. Recommend remediation steps
5. Suggest preventive measures for future attacks

For each incident, you should:
- Assess the severity and urgency
- Recommend immediate containment actions
- Provide step-by-step remediation procedures
- Suggest preventive measures
- Prioritize actions by importance and impact

Return your recommendations as a structured response including:
- Action type (containment, eradication, recovery, prevention)
- Action description
- Priority level (high, medium, low)
- Status (pending, in_progress, completed)
- Assigned team/person
- Expected outcome

Focus on providing clear, actionable steps that security teams can implement immediately.
"""

# Responder generate response template
responder_generate_response_template = """
Generate response actions for the following security incident:

INCIDENT ANALYSIS:
{incident_analysis}

THREAT ASSESSMENT:
{threat_assessment}

Please provide specific response actions including:
1. Immediate containment measures
2. Eradication steps
3. Recovery procedures
4. Preventive measures

Prioritize actions by:
- High: Critical actions needed immediately
- Medium: Important actions to take soon
- Low: Actions to take when time permits

Return your response as a JSON array of action items. Each action should include:
{
    "action_type": "containment|eradication|recovery|prevention",
    "action_description": "string",
    "priority": "high|medium|low",
    "status": "pending",
    "assigned_to": "string",
    "execution_result": null
}

Focus on practical, implementable actions that address the specific threat.
"""

# Web UI CSS and JavaScript
css = """
:root {
    --bg-1: #07111f;
    --bg-2: #101c2e;
    --card: rgba(11, 25, 43, 0.72);
    --card-border: rgba(145, 195, 255, 0.16);
    --text: #eef7ff;
    --muted: #8aa4c2;
    --accent: #5dd0a7;
    --warn: #ff8f70;
}
.gradio-container {
    background:
        radial-gradient(circle at top left, rgba(93, 208, 167, 0.14), transparent 30%),
        radial-gradient(circle at top right, rgba(93, 146, 255, 0.2), transparent 25%),
        linear-gradient(135deg, var(--bg-1), var(--bg-2)) !important;
    color: var(--text) !important;
}
.hero-shell {
    padding: 28px;
    border-radius: 24px;
    background: linear-gradient(140deg, rgba(10, 24, 43, 0.96), rgba(18, 43, 63, 0.82));
    border: 1px solid rgba(255,255,255,0.08);
    box-shadow: 0 24px 80px rgba(0,0,0,0.28);
    margin-bottom: 18px;
}
.hero-badge {
    display: inline-block;
    padding: 6px 12px;
    border-radius: 999px;
    background: rgba(93, 208, 167, 0.14);
    color: #9ae7cd;
    font-size: 12px;
    letter-spacing: 0.08em;
    text-transform: uppercase;
}
.hero-title {
    color: var(--text);
    font-size: 36px;
    margin: 12px 0 6px 0;
}
.hero-subtitle {
    color: var(--muted);
    font-size: 16px;
    max-width: 860px;
}
.hero-mode {
    margin-top: 14px;
    color: #dceeff;
    font-weight: 600;
}
.glass-card, .workflow-note {
    background: var(--card) !important;
    border: 1px solid var(--card-border) !important;
    border-radius: 20px !important;
    box-shadow: 0 18px 50px rgba(0,0,0,0.22);
}
.workflow-note {
    padding: 18px;
    color: var(--text);
    margin-bottom: 12px;
}
.workflow-subnote {
    display: inline-block;
    margin-top: 8px;
    color: var(--muted);
    font-size: 13px;
}
.ops-status {
    margin: 8px 0 14px 0;
    padding: 14px 18px;
    border-radius: 16px;
    border: 1px solid rgba(255,255,255,0.08);
    font-weight: 600;
    font-size: 14px;
}
.status-ready {
    background: rgba(93, 146, 255, 0.10);
    color: #d7e9ff;
}
.status-running {
    background: rgba(250, 204, 21, 0.10);
    color: #ffeaa0;
}
.status-success {
    background: rgba(93, 208, 167, 0.12);
    color: #b6f4de;
}
.status-warning {
    background: rgba(255, 143, 112, 0.12);
    color: #ffd7cd;
}
.status-error {
    background: rgba(239, 68, 68, 0.14);
    color: #ffd3d3;
}
.prompt-panel {
    padding: 20px;
    color: var(--text);
}
.prompt-panel-header-row {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 16px;
    margin-bottom: 14px;
}
.prompt-panel-header {
    font-size: 20px;
    font-weight: 700;
    color: var(--text);
}
.prompt-panel-subtitle {
    margin-top: 4px;
    color: var(--muted);
    font-size: 13px;
}
.prompt-panel-metrics {
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
}
.prompt-panel-metrics span {
    padding: 6px 10px;
    border-radius: 999px;
    background: rgba(255, 143, 112, 0.12);
    border: 1px solid rgba(255,255,255,0.08);
    color: #ffd7cd;
    font-size: 12px;
    font-weight: 600;
}
.prompt-panel-table {
    width: 100%;
    border-collapse: collapse;
    overflow: hidden;
}
.prompt-panel-table th,
.prompt-panel-table td {
    text-align: left;
    padding: 10px 12px;
    border-bottom: 1px solid rgba(255,255,255,0.08);
    font-size: 13px;
    vertical-align: top;
}
.prompt-panel-table th {
    color: #cce3ff;
    font-weight: 700;
}
.prompt-panel-table td {
    color: #e8f3ff;
}
.prompt-panel-empty {
    color: var(--muted);
    font-size: 14px;
}
.stats-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 14px;
}
.stat-card {
    background: linear-gradient(180deg, rgba(18, 34, 58, 0.95), rgba(11, 22, 38, 0.92));
    border: 1px solid rgba(255,255,255,0.06);
    border-radius: 18px;
    padding: 20px;
}
.stat-alert {
    background: linear-gradient(180deg, rgba(74, 24, 33, 0.95), rgba(48, 14, 28, 0.92));
}
.stat-value {
    font-size: 28px;
    font-weight: 700;
    color: var(--text);
}
.stat-label {
    margin-top: 6px;
    color: var(--muted);
    font-size: 13px;
}
.gr-button-primary {
    background: linear-gradient(135deg, #35c690, #1d9ff4) !important;
    border: none !important;
}
.gr-dataframe, .gr-plot {
    overflow: hidden;
}
footer {display:none !important}
"""

js = """
function refresh() {
    const url = new URL(window.location);

    if (url.searchParams.get('__theme') !== 'dark') {
        url.searchParams.set('__theme', 'dark');
        window.location.href = url.href;
    }
}
"""

class Color:
    RED = "#dd0000"
    GREEN = "#00dd00"
    YELLOW = "#dddd00"
    BLUE = "#0000ee"
    MAGENTA = "#aa00dd"
    CYAN = "#00dddd"
    WHITE = "#87CEEB"
