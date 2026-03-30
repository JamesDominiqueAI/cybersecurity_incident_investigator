import sqlite3
import json
from datetime import datetime
from typing import List, Dict, Optional
from pydantic import BaseModel, Field
from enum import Enum
import os
from dotenv import load_dotenv

load_dotenv()

PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB_PATH = os.path.join(PROJECT_DIR, "security_logs.db")
DB_PATH = os.path.abspath(os.getenv("LOGS_DB_PATH", DEFAULT_DB_PATH))


class SeverityLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EventType(str, Enum):
    FAILED_LOGIN = "failed_login"
    BRUTE_FORCE = "brute_force"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    DATA_EXFILTRATION = "data_exfiltration"
    MALWARE_DETECTION = "malware_detection"
    UNAUTHORIZED_ACCESS = "unauthorized_access"
    SUSPICIOUS_NETWORK = "suspicious_network"
    ANOMALOUS_BEHAVIOR = "anomalous_behavior"


class SecurityEvent(BaseModel):
    id: Optional[int] = None
    timestamp: str
    source_ip: str
    target_ip: Optional[str] = None
    username: Optional[str] = None
    event_type: EventType
    severity: SeverityLevel
    description: str
    raw_log: str
    metadata: Dict = Field(default_factory=dict)


class InvestigationResult(BaseModel):
    id: Optional[int] = None
    event_id: int
    timestamp: str
    investigator_name: str
    analysis_summary: str
    threat_assessment: str
    affected_assets: List[str]
    attack_vector: str
    confidence_score: float
    investigation_details: Dict = Field(default_factory=dict)


class ResponseAction(BaseModel):
    id: Optional[int] = None
    investigation_id: int
    timestamp: str
    action_type: str
    action_description: str
    priority: str
    status: str = "pending"
    assigned_to: Optional[str] = None
    execution_result: Optional[str] = None


class QuarantinedRAGDocument(BaseModel):
    id: Optional[int] = None
    doc_id: str
    doc_type: str
    source: str
    risk_score: float
    quarantine_reason: str
    quarantined_paths: List[str] = Field(default_factory=list)
    content_excerpt: str = ""
    metadata: Dict = Field(default_factory=dict)
    created_at: Optional[str] = None


class SecurityDatabase:
    def __init__(self, db_path: str = DB_PATH):
        self.db_path = db_path
        self.init_database()

    def init_database(self):
        """Initialize the database with required tables"""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            
            # Security events table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS security_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    target_ip TEXT,
                    username TEXT,
                    event_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    description TEXT NOT NULL,
                    raw_log TEXT NOT NULL,
                    metadata TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Investigation results table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS investigation_results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id INTEGER,
                    timestamp TEXT NOT NULL,
                    investigator_name TEXT NOT NULL,
                    analysis_summary TEXT NOT NULL,
                    threat_assessment TEXT NOT NULL,
                    affected_assets TEXT NOT NULL,
                    attack_vector TEXT NOT NULL,
                    confidence_score REAL NOT NULL,
                    investigation_details TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (event_id) REFERENCES security_events (id)
                )
            ''')
            
            # Response actions table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS response_actions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    investigation_id INTEGER,
                    timestamp TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    action_description TEXT NOT NULL,
                    priority TEXT NOT NULL,
                    status TEXT DEFAULT 'pending',
                    assigned_to TEXT,
                    execution_result TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (investigation_id) REFERENCES investigation_results (id)
                )
            ''')

            cursor.execute('''
                CREATE TABLE IF NOT EXISTS rag_quarantine (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    doc_id TEXT NOT NULL,
                    doc_type TEXT NOT NULL,
                    source TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    quarantine_reason TEXT NOT NULL,
                    quarantined_paths TEXT,
                    content_excerpt TEXT,
                    metadata TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE(doc_id)
                )
            ''')
            
            conn.commit()

    def insert_event(self, event: SecurityEvent) -> int:
        """Insert a new security event"""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO security_events (
                    timestamp, source_ip, target_ip, username, event_type, 
                    severity, description, raw_log, metadata
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                event.timestamp, event.source_ip, event.target_ip,
                event.username, event.event_type.value, event.severity.value,
                event.description, event.raw_log, json.dumps(event.metadata)
            ))
            conn.commit()
            result = cursor.lastrowid
            return result if result is not None else 0

    def get_events(self, limit: int = 100, offset: int = 0) -> List[SecurityEvent]:
        """Retrieve security events"""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT id, timestamp, source_ip, target_ip, username, 
                       event_type, severity, description, raw_log, metadata
                FROM security_events 
                ORDER BY timestamp DESC 
                LIMIT ? OFFSET ?
            ''', (limit, offset))
            
            events = []
            for row in cursor.fetchall():
                event_data = {
                    'id': row[0],
                    'timestamp': row[1],
                    'source_ip': row[2],
                    'target_ip': row[3],
                    'username': row[4],
                    'event_type': EventType(row[5]),
                    'severity': SeverityLevel(row[6]),
                    'description': row[7],
                    'raw_log': row[8],
                    'metadata': json.loads(row[9]) if row[9] else {}
                }
                events.append(SecurityEvent(**event_data))
            return events

    def get_events_by_type(self, event_type: EventType) -> List[SecurityEvent]:
        """Get events by type"""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT id, timestamp, source_ip, target_ip, username, 
                       event_type, severity, description, raw_log, metadata
                FROM security_events 
                WHERE event_type = ?
                ORDER BY timestamp DESC
            ''', (event_type.value,))
            
            events = []
            for row in cursor.fetchall():
                event_data = {
                    'id': row[0],
                    'timestamp': row[1],
                    'source_ip': row[2],
                    'target_ip': row[3],
                    'username': row[4],
                    'event_type': EventType(row[5]),
                    'severity': SeverityLevel(row[6]),
                    'description': row[7],
                    'raw_log': row[8],
                    'metadata': json.loads(row[9]) if row[9] else {}
                }
                events.append(SecurityEvent(**event_data))
            return events

    def get_events_by_ip(self, ip_address: str) -> List[SecurityEvent]:
        """Get events by source or target IP"""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT id, timestamp, source_ip, target_ip, username, 
                       event_type, severity, description, raw_log, metadata
                FROM security_events 
                WHERE source_ip = ? OR target_ip = ?
                ORDER BY timestamp DESC
            ''', (ip_address, ip_address))
            
            events = []
            for row in cursor.fetchall():
                event_data = {
                    'id': row[0],
                    'timestamp': row[1],
                    'source_ip': row[2],
                    'target_ip': row[3],
                    'username': row[4],
                    'event_type': EventType(row[5]),
                    'severity': SeverityLevel(row[6]),
                    'description': row[7],
                    'raw_log': row[8],
                    'metadata': json.loads(row[9]) if row[9] else {}
                }
                events.append(SecurityEvent(**event_data))
            return events

    def insert_investigation(self, investigation: InvestigationResult) -> int:
        """Insert investigation result"""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO investigation_results (
                    event_id, timestamp, investigator_name, analysis_summary,
                    threat_assessment, affected_assets, attack_vector, confidence_score,
                    investigation_details
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                investigation.event_id, investigation.timestamp, investigation.investigator_name,
                investigation.analysis_summary, investigation.threat_assessment,
                json.dumps(investigation.affected_assets), investigation.attack_vector,
                investigation.confidence_score, json.dumps(investigation.investigation_details)
            ))
            conn.commit()
            result = cursor.lastrowid
            return result if result is not None else 0

    def insert_response_action(self, action: ResponseAction) -> int:
        """Insert response action"""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO response_actions (
                    investigation_id, timestamp, action_type, action_description,
                    priority, status, assigned_to, execution_result
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                action.investigation_id, action.timestamp, action.action_type,
                action.action_description, action.priority, action.status,
                action.assigned_to, action.execution_result
            ))
            conn.commit()
            result = cursor.lastrowid
            return result if result is not None else 0

    def get_investigations(self, event_id: Optional[int] = None) -> List[InvestigationResult]:
        """Get investigation results"""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            if event_id:
                cursor.execute('''
                    SELECT id, event_id, timestamp, investigator_name, analysis_summary,
                           threat_assessment, affected_assets, attack_vector, confidence_score,
                           investigation_details
                    FROM investigation_results 
                    WHERE event_id = ?
                    ORDER BY timestamp DESC
                ''', (event_id,))
            else:
                cursor.execute('''
                    SELECT id, event_id, timestamp, investigator_name, analysis_summary,
                           threat_assessment, affected_assets, attack_vector, confidence_score,
                           investigation_details
                    FROM investigation_results 
                    ORDER BY timestamp DESC
                ''')
            
            investigations = []
            for row in cursor.fetchall():
                investigation_data = {
                    'id': row[0],
                    'event_id': row[1],
                    'timestamp': row[2],
                    'investigator_name': row[3],
                    'analysis_summary': row[4],
                    'threat_assessment': row[5],
                    'affected_assets': json.loads(row[6]),
                    'attack_vector': row[7],
                    'confidence_score': row[8],
                    'investigation_details': json.loads(row[9]) if row[9] else {}
                }
                investigations.append(InvestigationResult(**investigation_data))
            return investigations

    def get_response_actions(self, investigation_id: Optional[int] = None) -> List[ResponseAction]:
        """Get response actions"""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            if investigation_id:
                cursor.execute('''
                    SELECT id, investigation_id, timestamp, action_type, action_description,
                           priority, status, assigned_to, execution_result
                    FROM response_actions 
                    WHERE investigation_id = ?
                    ORDER BY timestamp DESC
                ''', (investigation_id,))
            else:
                cursor.execute('''
                    SELECT id, investigation_id, timestamp, action_type, action_description,
                           priority, status, assigned_to, execution_result
                    FROM response_actions 
                    ORDER BY timestamp DESC
                ''')
            
            actions = []
            for row in cursor.fetchall():
                action_data = {
                    'id': row[0],
                    'investigation_id': row[1],
                    'timestamp': row[2],
                    'action_type': row[3],
                    'action_description': row[4],
                    'priority': row[5],
                    'status': row[6],
                    'assigned_to': row[7],
                    'execution_result': row[8]
                }
                actions.append(ResponseAction(**action_data))
            return actions

    def update_response_action(self, action_id: int, status: str, execution_result: Optional[str] = None):
        """Update response action status"""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute('''
                UPDATE response_actions 
                SET status = ?, execution_result = ?, updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
            ''', (status, execution_result, action_id))
            conn.commit()

    def insert_or_update_quarantined_rag_document(self, document: QuarantinedRAGDocument) -> int:
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute(
                '''
                INSERT INTO rag_quarantine (
                    doc_id, doc_type, source, risk_score, quarantine_reason,
                    quarantined_paths, content_excerpt, metadata, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(doc_id) DO UPDATE SET
                    doc_type=excluded.doc_type,
                    source=excluded.source,
                    risk_score=excluded.risk_score,
                    quarantine_reason=excluded.quarantine_reason,
                    quarantined_paths=excluded.quarantined_paths,
                    content_excerpt=excluded.content_excerpt,
                    metadata=excluded.metadata,
                    updated_at=CURRENT_TIMESTAMP
                ''',
                (
                    document.doc_id,
                    document.doc_type,
                    document.source,
                    document.risk_score,
                    document.quarantine_reason,
                    json.dumps(document.quarantined_paths),
                    document.content_excerpt,
                    json.dumps(document.metadata),
                ),
            )
            conn.commit()
            cursor.execute("SELECT id FROM rag_quarantine WHERE doc_id = ?", (document.doc_id,))
            row = cursor.fetchone()
            return row[0] if row else 0

    def get_quarantined_rag_documents(self, limit: int = 100) -> List[QuarantinedRAGDocument]:
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute(
                '''
                SELECT id, doc_id, doc_type, source, risk_score, quarantine_reason,
                       quarantined_paths, content_excerpt, metadata, created_at
                FROM rag_quarantine
                ORDER BY created_at DESC
                LIMIT ?
                ''',
                (limit,),
            )
            documents = []
            for row in cursor.fetchall():
                documents.append(
                    QuarantinedRAGDocument(
                        id=row[0],
                        doc_id=row[1],
                        doc_type=row[2],
                        source=row[3],
                        risk_score=row[4],
                        quarantine_reason=row[5],
                        quarantined_paths=json.loads(row[6]) if row[6] else [],
                        content_excerpt=row[7] or "",
                        metadata=json.loads(row[8]) if row[8] else {},
                        created_at=row[9],
                    )
                )
            return documents

    def is_rag_document_quarantined(self, doc_id: str) -> bool:
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT 1 FROM rag_quarantine WHERE doc_id = ? LIMIT 1", (doc_id,))
            return cursor.fetchone() is not None

    def get_recent_events(self, hours: int = 24) -> List[SecurityEvent]:
        """Get events from the last N hours."""
        cutoff = datetime.now().timestamp() - (hours * 3600)
        recent_events = []

        for event in self.get_events(limit=10000, offset=0):
            try:
                event_ts = datetime.fromisoformat(event.timestamp).timestamp()
            except ValueError:
                continue

            if event_ts >= cutoff:
                recent_events.append(event)

        return recent_events
