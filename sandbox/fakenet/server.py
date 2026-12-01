#!/usr/bin/env python3
"""
Fake Internet Service for Malware Sandbox
Provides DNS spoofing and HTTP/HTTPS interception
"""

import socket
import threading
import time
from http.server import HTTPServer, BaseHTTPRequestHandler
import logging

logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s] [%(levelname)s] %(message)s'
)
logger = logging.getLogger(__name__)

class FakeHTTPHandler(BaseHTTPRequestHandler):
    """Handle all HTTP requests with generic responses"""
    
    def do_GET(self):
        logger.info(f"HTTP GET {self.client_address[0]} -> {self.path}")
        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.end_headers()
        self.wfile.write(b"<html><body>Fake Internet Service</body></html>")
    
    def do_POST(self):
        content_length = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(content_length)
        logger.info(f"HTTP POST {self.client_address[0]} -> {self.path} ({len(body)} bytes)")
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(b'{"status": "received"}')
    
    def log_message(self, format, *args):
        pass  # Suppress default logging

class SimpleDNSServer:
    """Simple UDP DNS server that spoofs all queries"""
    
    def __init__(self, port=53):
        self.port = port
        self.sock = None
        self.running = False
    
    def start(self):
        """Start DNS server"""
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.sock.bind(('0.0.0.0', self.port))
            self.running = True
            logger.info(f"DNS Server started on port {self.port}")
            
            thread = threading.Thread(target=self._serve, daemon=True)
            thread.start()
        except Exception as e:
            logger.error(f"Failed to start DNS server: {e}")
    
    def _serve(self):
        """Serve DNS requests"""
        while self.running:
            try:
                data, addr = self.sock.recvfrom(512)
                logger.info(f"DNS Query from {addr[0]}")
                response = self._craft_response(data)
                self.sock.sendto(response, addr)
            except Exception as e:
                if self.running:
                    logger.error(f"DNS error: {e}")
                break
    
    def _craft_response(self, query):
        """Craft a fake DNS response"""
        if len(query) < 12:
            return query
        
        response = query[:2]  # Copy transaction ID
        response += b'\x81\x80'  # Standard response flags
        response += query[4:6]  # Questions
        response += b'\x00\x01'  # Answers: 1
        response += query[8:12]  # Authority + Additional
        
        if len(query) > 12:
            response += query[12:]  # Question section
            response += b'\xc0\x0c'  # Pointer to name
            response += b'\x00\x01'  # Type: A
            response += b'\x00\x01'  # Class: IN
            response += b'\x00\x00\x00\x78'  # TTL: 120
            response += b'\x00\x04'  # Data length: 4
            response += b'\x7f\x00\x00\x01'  # 127.0.0.1 (localhost)
        
        return response
    
    def stop(self):
        """Stop DNS server"""
        self.running = False
        if self.sock:
            self.sock.close()

def main():
    logger.info("Fake Internet Service Starting...")
    
    dns = SimpleDNSServer(port=53)
    dns.start()
    
    try:
        http_server = HTTPServer(('0.0.0.0', 80), FakeHTTPHandler)
        logger.info("HTTP Server started on port 80")
        http_server.serve_forever()
    except PermissionError:
        logger.warning("HTTP port 80 requires root; trying port 8080")
        http_server = HTTPServer(('0.0.0.0', 8080), FakeHTTPHandler)
        logger.info("HTTP Server started on port 8080")
        http_server.serve_forever()
    except KeyboardInterrupt:
        logger.info("Shutting down...")
        dns.stop()

if __name__ == "__main__":
    main()
