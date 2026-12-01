#!/bin/bash
# USB Defense - Quick Start

echo " USB Defense - Starting Services"
echo ""

# Start backend server
cd /backend
source backend/bin/activate
uvicorn api.main:app --reload --host 0.0.0.0 --port 8000 &
BACKEND_PID=$!
echo "Backend started (PID: $BACKEND_PID)"

# Start frontend dev server
cd /frontend/usbdef
npm run dev &
FRONTEND_PID=$!
echo " Frontend started (PID: $FRONTEND_PID)"

# Wait for frontend to be ready before starting UI
echo " Waiting for frontend to be ready..."
sleep 5

# Start UI
cd /ui
ELECTRON_ENABLE_SANDBOX=0 npm run start &
UI_PID=$!
echo "  app started (PID: $UI_PID)"

echo ""
echo " Services running:"
echo "   Backend:  http://localhost:8000"
echo "   Frontend: http://localhost:3000"
echo "   UI:        app"
echo ""
echo "Press Ctrl+C to stop all..."
echo ""

# Wait for all background processes
wait $BACKEND_PID $FRONTEND_PID $UI_PID
