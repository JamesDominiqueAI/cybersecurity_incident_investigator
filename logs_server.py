from mcp.server.fastmcp import FastMCP
from pydantic import BaseModel, Field
from security_db import SecurityDatabase, SecurityEvent, EventType, SeverityLevel
from typing import List, Optional
import json

mcp = FastMCP("logs-server")

db = SecurityDatabase()

class GetEventsRequest(BaseModel):
    limit: int = Field(default=100, description="Maximum number of events to return")
    offset: int = Field(default=0, description="Offset for pagination")

class GetEventsByTypeRequest(BaseModel):
    event_type: str = Field(description="Type of security event to filter by")
    limit: int = Field(default=100, description="Maximum number of events to return")

class GetEventsByIPRequest(BaseModel):
    ip_address: str = Field(description="IP address to filter events by")
    limit: int = Field(default=100, description="Maximum number of events to return")

class GetRecentEventsRequest(BaseModel):
    hours: int = Field(default=24, description="Number of hours to look back for events")

class InsertEventRequest(BaseModel):
    timestamp: str = Field(description="Event timestamp")
    source_ip: str = Field(description="Source IP address")
    target_ip: Optional[str] = Field(default=None, description="Target IP address")
    username: Optional[str] = Field(default=None, description="Username involved")
    event_type: str = Field(description="Type of security event")
    severity: str = Field(description="Severity level")
    description: str = Field(description="Event description")
    raw_log: str = Field(description="Raw log entry")
    metadata: dict = Field(default_factory=dict, description="Additional metadata")

@mcp.tool()
async def get_security_events(request: GetEventsRequest) -> str:
    """Retrieve security events from the database"""
    try:
        events = db.get_events(limit=request.limit, offset=request.offset)
        return json.dumps([event.model_dump(mode="json") for event in events])
    except Exception as e:
        return f"Error retrieving events: {str(e)}"

@mcp.tool()
async def get_security_events_by_type(request: GetEventsByTypeRequest) -> str:
    """Get security events filtered by event type"""
    try:
        event_type = EventType(request.event_type)
        events = db.get_events_by_type(event_type)
        return json.dumps([event.model_dump(mode="json") for event in events])
    except ValueError as e:
        return f"Invalid event type: {str(e)}"
    except Exception as e:
        return f"Error retrieving events by type: {str(e)}"

@mcp.tool()
async def get_security_events_by_ip(request: GetEventsByIPRequest) -> str:
    """Get security events filtered by IP address"""
    try:
        events = db.get_events_by_ip(request.ip_address)
        return json.dumps([event.model_dump(mode="json") for event in events])
    except Exception as e:
        return f"Error retrieving events by IP: {str(e)}"

@mcp.tool()
async def get_recent_security_events(request: GetRecentEventsRequest) -> str:
    """Get security events from the last N hours"""
    try:
        events = db.get_recent_events(hours=request.hours)
        return json.dumps([event.model_dump(mode="json") for event in events])
    except Exception as e:
        return f"Error retrieving recent events: {str(e)}"

@mcp.tool()
async def insert_security_event(request: InsertEventRequest) -> str:
    """Insert a new security event into the database"""
    try:
        event = SecurityEvent(
            timestamp=request.timestamp,
            source_ip=request.source_ip,
            target_ip=request.target_ip,
            username=request.username,
            event_type=EventType(request.event_type),
            severity=SeverityLevel(request.severity),
            description=request.description,
            raw_log=request.raw_log,
            metadata=request.metadata
        )
        event_id = db.insert_event(event)
        return f"Successfully inserted event with ID: {event_id}"
    except ValueError as e:
        return f"Invalid input data: {str(e)}"
    except Exception as e:
        return f"Error inserting event: {str(e)}"

@mcp.resource("logs://security-events/{event_id}")
async def read_security_event_resource(event_id: str) -> str:
    """Read a specific security event by ID"""
    try:
        events = db.get_events(limit=1, offset=0)
        for event in events:
            if str(event.id) == event_id:
                return json.dumps(event.model_dump(mode="json"))
        return f"Event with ID {event_id} not found"
    except Exception as e:
        return f"Error reading event resource: {str(e)}"

@mcp.resource("logs://security-events/recent/{hours}")
async def read_recent_events_resource(hours: str) -> str:
    """Read recent security events"""
    try:
        hours_int = int(hours)
        events = db.get_recent_events(hours=hours_int)
        return json.dumps([event.model_dump(mode="json") for event in events])
    except ValueError:
        return f"Invalid hours value: {hours}"
    except Exception as e:
        return f"Error reading recent events: {str(e)}"

@mcp.resource("logs://security-events/type/{event_type}")
async def read_events_by_type_resource(event_type: str) -> str:
    """Read security events by type"""
    try:
        event_type_enum = EventType(event_type)
        events = db.get_events_by_type(event_type_enum)
        return json.dumps([event.model_dump(mode="json") for event in events])
    except ValueError:
        return f"Invalid event type: {event_type}"
    except Exception as e:
        return f"Error reading events by type: {str(e)}"

if __name__ == "__main__":
    mcp.run(transport='stdio')
