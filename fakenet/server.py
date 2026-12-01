#!/usr/bin/env python3
from flask import Flask, request
import logging

app = Flask(__name__)

# Set up logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

@app.route('/', defaults={'path': ''}, methods=['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS'])
@app.route('/<path:path>', methods=['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS'])
def catch_all(path):
    logger.info(f"Request: {request.method} {request.path}")
    logger.info(f"Headers: {dict(request.headers)}")
    if request.data:
        logger.info(f"Body: {request.data[:200]}")
    
    # Return generic responses
    if request.method == 'GET':
        return {"message": "fake internet response"}, 200
    elif request.method == 'POST':
        return {"status": "ok"}, 201
    elif request.method == 'HEAD':
        return "", 200
    else:
        return {"status": "accepted"}, 202

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=80)
