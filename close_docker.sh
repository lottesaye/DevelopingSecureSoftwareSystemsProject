#!/bin/bash

SESSION="fourbuilds"

echo "Stopping Docker containers..."
docker compose down -v

echo "Killing tmux session '$SESSION'..."
tmux kill-session -t $SESSION 2>/dev/null

echo "All done!"
