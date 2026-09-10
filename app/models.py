"Scan Request/response models"
import re
import socket
from typing import Optional, List, Dict
import ipaddress
from pydantic import BaseModel, Field, field_validator


def _is_private_ip(ip_str: str) -> bool:
    """Check if an IP address is private or reserved."""
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_loopback or ip.is_private or ip.is_reserved
    except ValueError:
        return False


def _check_ssrf_ip_literal(netloc: str) -> None:
    """
    Checks if the netloc contains an IP literal (e.g., 192.168.1.1).
    Rejects private/internal IP ranges to prevent SSRF attacks.
    """
    # Extract host part (remove port if present)
    host = netloc.split(':')[0]
    
    # Check if it's an IP literal (IPv4 or IPv6)
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback or ip.is_private or ip.is_reserved:
            raise ValueError("IP address is in a private or reserved range, not allowed for security reasons")
    except ValueError as e:
        # If it's not a valid IP, that's fine (it's a hostname)
        # But re-raise if it's our SSRF check error
        if "not allowed" in str(e):
            raise
        pass


def _is_safe_host(hostname: str) -> bool:
    """
    Checks if the given hostname resolves to a public IP address.
    This is a basic check to prevent SSRF attacks by rejecting private/internal IP ranges.
    
    Why each check:
        is_loopback: Rejects localhost addresses (127.0.0.1, ::1)
        is_private: Rejects private IP ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)
        is_reserved: Rejects reserved IP ranges (e.g., 169.254.0.0/16)
    
    socket.gaierror is caught to handle cases where the hostname cannot be resolved, which is treated as unsafe.

    """
    try:
        try:
            ascii_hostname = hostname.encode("idna").decode("ascii")
        except (UnicodeError, UnicodeDecodeError):
            ascii_hostname = hostname  # Fallback to original if IDNA encoding fails
        ip = ipaddress.ip_address(socket.gethostbyname(ascii_hostname))
        return not (ip.is_loopback or ip.is_private or ip.is_reserved)
    except (socket.gaierror, ValueError):
        return False

class ScanRequest(BaseModel):
    """
    Represents the expected structure of the JSON payload for initiating a scan.
    The target_url field is validated to ensure it includes a valid scheme (http or https) and a network location (domain).
    It also checks for the presence of characters that are never valid in URLs (like newlines or null bytes) to prevent malformed input.
    This validation helps ensure that the API receives well-formed URLs, which can prevent errors during scanning and reduce the risk of certain types of injection attacks.

    """
    target_url: str = Field(
        ...,
        description= "The URL to be scanned. Must include the scheme (http:// or https://) and a valid domain",
        examples = [
            "https://example.com",
            # "http://testsite.local",
            "https://subdomain.example.com/path?query=param#fragment"
            # "http://192.168.1.1:8080"
        ]
        
    )
    
    @field_validator('target_url')
    @classmethod
    def validate_url(cls, v: str) -> str:
        from urllib.parse import urlparse

        # __Step 1: Parse and require scheme and netloc__
        result = urlparse(v)
        if not all([result.scheme, result.netloc]):
            raise ValueError("URL must include scheme (e.g. https:// or http:// )  and domain")

        # __Step 2: Only allow http and https schemes__
        if result.scheme not in ["http", "https"]:
            raise ValueError("URL scheme must be http or https")
        
        # __Step 3: Block characters that are never valid in any URL context
        #     Note: &, ?, =, #, +, % are all legitimate URL characters
        #     We only block things that represent malformed or injected input
        if re.search(r'[\n\r\x00 ]', v):
            raise ValueError("URL contains invalid characters")

        # __Step 4: SSRF protection - resolve hostname and reject private/internal ranges
        hostname = result.hostname or ""     # strips port, lowercases automatically

        # __A) Block Known Private hostnames__
        PRIVATE_HOSTNAMES = {
            "localhost",
            "ip6-localhost",
            "ip6-loopback",
            "broadcasthost",
        }
        if hostname in PRIVATE_HOSTNAMES:
            raise ValueError(
                "IP address is in a private or reserved range, not allowed for security reasons"
            )

        # __B) Block IP literals that are private/internal__
        try:
            ip = ipaddress.ip_address(hostname)
            if any([
                ip.is_loopback,        # 127.x.x.x, ::1
                ip.is_private,         # 10.x, 172.16-31.x, 192.168.x
                ip.is_reserved,         # IETF reserved blocks
                ip.is_link_local,       # 169.254.x.x (AWS metadata)
                ip.is_multicast,        # 224.x - 239.x
                ip.is_unspecified,      # 0.0.0.0
                ]):
                raise ValueError("IP address is in a private or reserved range, not allowed for security reasons")

        except ValueError as e:
            # If it's not a valid IP, that's fine (it's a hostname)
            # But re-raise if it's our SSRF check error
            if "private or reserved range" in str(e):
                raise     # re-raise our SSRF error

        # __C) Resolve hostname and check if it resolves to a private/internal IP__
        if not _is_safe_host(hostname):
            raise ValueError("URL resolves to a private or internal IP address, not allowed for security reasons")

        # __Step 5: Return the validated URL__
        return v
       

class ScanResponse(BaseModel):
    scan_id: str = Field(
        ..., 
        description="Unique identifier for the scan, returned when a scan is initiated. Used to check status and retrieve results."
    )
    target: Optional[str] = Field(
        default=None,
        description="The URL that was scanned. Included in responses for traceability, " \
        "but may be omitted in some error cases where the scan couldn't be initiated properly."
    )  
    status: str = Field(
        ..., 
        description="Current status of the scan. Possible values: in_progress, completed, failed"
    )
    results: Optional[List[Dict]] = Field(
        default=None,
        description="List of vulnerability findings from the scan. Each finding is a dictionary containing details about the vulnerability. " \
        "This field is included in completed scans and may be omitted or null in in-progress or failed scans."
    )
    error: Optional[str] = Field(
        default=None,
        description="Error message if the scan failed. Null if the scan is in progress or completed successfully."
    )