from mcp.server.fastmcp import FastMCP
from pydantic import BaseModel, Field
from typing import List, Dict, Optional
import json
import requests
from datetime import datetime, timedelta
import ipaddress

mcp = FastMCP("network-server")

class NetworkThreatIntel(BaseModel):
    ip_address: str
    threat_level: str
    threat_types: List[str]
    last_seen: str
    confidence: float
    source: str

class NetworkScanRequest(BaseModel):
    target_ip: str = Field(description="IP address to scan")
    scan_type: str = Field(default="basic", description="Type of scan to perform")

class ThreatIntelRequest(BaseModel):
    ip_address: str = Field(description="IP address to check for threat intelligence")

class NetworkFlowRequest(BaseModel):
    source_ip: Optional[str] = Field(default=None, description="Source IP to filter flows")
    target_ip: Optional[str] = Field(default=None, description="Target IP to filter flows")
    time_range_hours: int = Field(default=24, description="Time range in hours")

class GeoLocationRequest(BaseModel):
    ip_address: str = Field(description="IP address to geolocate")

# Mock threat intelligence database
THREAT_INTEL_DB = {
    "192.168.1.100": NetworkThreatIntel(
        ip_address="192.168.1.100",
        threat_level="high",
        threat_types=["brute_force", "credential_stuffing"],
        last_seen="2024-01-15T14:45:00Z",
        confidence=0.95,
        source="internal_analysis"
    ),
    "10.0.0.50": NetworkThreatIntel(
        ip_address="10.0.0.50",
        threat_level="medium",
        threat_types=["suspicious_activity"],
        last_seen="2024-01-15T10:30:00Z",
        confidence=0.75,
        source="siem_alerts"
    )
}

# Mock network flows
NETWORK_FLOWS = [
    {
        "timestamp": "2024-01-15T14:30:00Z",
        "source_ip": "192.168.1.100",
        "target_ip": "10.0.0.10",
        "protocol": "TCP",
        "port": 22,
        "bytes_sent": 1024,
        "bytes_received": 512,
        "connection_state": "established"
    },
    {
        "timestamp": "2024-01-15T14:31:00Z",
        "source_ip": "192.168.1.100",
        "target_ip": "10.0.0.10",
        "protocol": "TCP",
        "port": 22,
        "bytes_sent": 2048,
        "bytes_received": 1024,
        "connection_state": "established"
    },
    {
        "timestamp": "2024-01-15T14:32:00Z",
        "source_ip": "172.16.0.20",
        "target_ip": "10.0.0.15",
        "protocol": "HTTP",
        "port": 80,
        "bytes_sent": 512,
        "bytes_received": 2048,
        "connection_state": "closed"
    }
]

@mcp.tool()
async def get_network_threat_intelligence(request: ThreatIntelRequest) -> str:
    """Get threat intelligence for an IP address"""
    try:
        # Check if IP exists in our mock database
        if request.ip_address in THREAT_INTEL_DB:
            threat_data = THREAT_INTEL_DB[request.ip_address]
            return json.dumps(threat_data.model_dump(mode="json"))
        
        # For unknown IPs, return safe response
        return json.dumps({
            "ip_address": request.ip_address,
            "threat_level": "unknown",
            "threat_types": [],
            "last_seen": None,
            "confidence": 0.0,
            "source": "no_data"
        })
    except Exception as e:
        return f"Error retrieving threat intelligence: {str(e)}"

@mcp.tool()
async def perform_network_scan(request: NetworkScanRequest) -> str:
    """Perform a network scan on a target IP"""
    try:
        # Validate IP address
        try:
            ipaddress.ip_address(request.target_ip)
        except ValueError:
            return f"Invalid IP address: {request.target_ip}"
        
        # Mock scan results based on scan type
        if request.scan_type == "basic":
            scan_results = {
                "target_ip": request.target_ip,
                "scan_type": "basic",
                "timestamp": datetime.now().isoformat(),
                "open_ports": [22, 80, 443],
                "services": {
                    "22": "SSH",
                    "80": "HTTP",
                    "443": "HTTPS"
                },
                "status": "completed"
            }
        elif request.scan_type == "detailed":
            scan_results = {
                "target_ip": request.target_ip,
                "scan_type": "detailed",
                "timestamp": datetime.now().isoformat(),
                "open_ports": [22, 25, 53, 80, 110, 143, 443, 993, 995],
                "services": {
                    "22": "SSH OpenSSH 8.2p1",
                    "25": "SMTP Postfix",
                    "53": "DNS",
                    "80": "HTTP Apache 2.4.41",
                    "110": "POP3 Dovecot",
                    "143": "IMAP Dovecot",
                    "443": "HTTPS Apache 2.4.41",
                    "993": "IMAPS Dovecot",
                    "995": "POP3S Dovecot"
                },
                "vulnerabilities": [
                    "Outdated SSH version detected",
                    "HTTP server banner exposed"
                ],
                "status": "completed"
            }
        else:
            return f"Unknown scan type: {request.scan_type}"
        
        return json.dumps(scan_results)
    except Exception as e:
        return f"Error performing network scan: {str(e)}"

@mcp.tool()
async def get_network_flows(request: NetworkFlowRequest) -> str:
    """Get network flow data filtered by criteria"""
    try:
        # Filter flows based on criteria
        filtered_flows = []
        
        for flow in NETWORK_FLOWS:
            # Check time range
            flow_time = datetime.fromisoformat(flow["timestamp"].replace('Z', '+00:00'))
            cutoff_time = datetime.now() - timedelta(hours=request.time_range_hours)
            
            if flow_time < cutoff_time:
                continue
            
            # Check source IP filter
            if request.source_ip and flow["source_ip"] != request.source_ip:
                continue
            
            # Check target IP filter
            if request.target_ip and flow["target_ip"] != request.target_ip:
                continue
            
            filtered_flows.append(flow)
        
        return json.dumps({
            "flows": filtered_flows,
            "total_count": len(filtered_flows),
            "time_range_hours": request.time_range_hours,
            "filters_applied": {
                "source_ip": request.source_ip,
                "target_ip": request.target_ip
            }
        })
    except Exception as e:
        return f"Error retrieving network flows: {str(e)}"

@mcp.tool()
async def get_ip_geolocation(request: GeoLocationRequest) -> str:
    """Get geolocation information for an IP address"""
    try:
        # Validate IP address
        try:
            ipaddress.ip_address(request.ip_address)
        except ValueError:
            return f"Invalid IP address: {request.ip_address}"
        
        # Mock geolocation data
        mock_geo_data = {
            "8.8.8.8": {
                "country": "United States",
                "region": "California",
                "city": "Mountain View",
                "latitude": 37.4056,
                "longitude": -122.0775,
                "isp": "Google LLC",
                "organization": "Google Public DNS",
                "is_tor": False,
                "is_proxy": False
            },
            "192.168.1.100": {
                "country": "Unknown",
                "region": "Unknown",
                "city": "Unknown",
                "latitude": None,
                "longitude": None,
                "isp": "Private Network",
                "organization": "RFC1918 Private IP",
                "is_tor": False,
                "is_proxy": False
            }
        }
        
        if request.ip_address in mock_geo_data:
            geo_data = mock_geo_data[request.ip_address]
        else:
            # Default response for unknown IPs
            geo_data = {
                "country": "Unknown",
                "region": "Unknown", 
                "city": "Unknown",
                "latitude": None,
                "longitude": None,
                "isp": "Unknown",
                "organization": "Unknown",
                "is_tor": False,
                "is_proxy": False
            }
        
        geo_data["ip_address"] = request.ip_address
        geo_data["timestamp"] = datetime.now().isoformat()
        
        return json.dumps(geo_data)
    except Exception as e:
        return f"Error retrieving geolocation: {str(e)}"

@mcp.tool()
async def analyze_network_anomalies(request: NetworkFlowRequest) -> str:
    """Analyze network flows for anomalies"""
    try:
        flows = await get_network_flows(request)
        flows_data = json.loads(flows)
        
        anomalies = []
        
        # Analyze for common anomalies
        for flow in flows_data.get("flows", []):
            # Check for unusual ports
            if flow["port"] not in [22, 25, 53, 80, 110, 143, 443, 993, 995]:
                anomalies.append({
                    "type": "unusual_port",
                    "description": f"Connection to unusual port {flow['port']}",
                    "source_ip": flow["source_ip"],
                    "target_ip": flow["target_ip"],
                    "severity": "medium"
                })
            
            # Check for high volume transfers
            total_bytes = flow["bytes_sent"] + flow["bytes_received"]
            if total_bytes > 1000000:  # 1MB threshold
                anomalies.append({
                    "type": "high_volume_transfer",
                    "description": f"High volume data transfer: {total_bytes} bytes",
                    "source_ip": flow["source_ip"],
                    "target_ip": flow["target_ip"],
                    "severity": "high"
                })
            
            # Check for long-lived connections
            if flow["connection_state"] == "established":
                anomalies.append({
                    "type": "long_lived_connection",
                    "description": "Long-lived connection detected",
                    "source_ip": flow["source_ip"],
                    "target_ip": flow["target_ip"],
                    "severity": "low"
                })
        
        return json.dumps({
            "anomalies": anomalies,
            "total_anomalies": len(anomalies),
            "analysis_timestamp": datetime.now().isoformat(),
            "filters_applied": flows_data.get("filters_applied", {})
        })
    except Exception as e:
        return f"Error analyzing network anomalies: {str(e)}"

@mcp.resource("network://threat-intel/{ip_address}")
async def read_threat_intel_resource(ip_address: str) -> str:
    """Read threat intelligence for an IP address"""
    try:
        if ip_address in THREAT_INTEL_DB:
            threat_data = THREAT_INTEL_DB[ip_address]
            return json.dumps(threat_data.model_dump(mode="json"))
        else:
            return json.dumps({
                "ip_address": ip_address,
                "threat_level": "unknown",
                "threat_types": [],
                "last_seen": None,
                "confidence": 0.0,
                "source": "no_data"
            })
    except Exception as e:
        return f"Error reading threat intelligence resource: {str(e)}"

@mcp.resource("network://flows/{time_range}")
async def read_network_flows_resource(time_range: str) -> str:
    """Read network flows for a time range"""
    try:
        hours = int(time_range)
        flows = await get_network_flows(NetworkFlowRequest(time_range_hours=hours))
        return flows
    except ValueError:
        return f"Invalid time range: {time_range}"
    except Exception as e:
        return f"Error reading network flows resource: {str(e)}"

@mcp.resource("network://geolocation/{ip_address}")
async def read_geolocation_resource(ip_address: str) -> str:
    """Read geolocation information for an IP address"""
    try:
        geo_data = await get_ip_geolocation(GeoLocationRequest(ip_address=ip_address))
        return geo_data
    except Exception as e:
        return f"Error reading geolocation resource: {str(e)}"

if __name__ == "__main__":
    mcp.run(transport='stdio')
