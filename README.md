To add this MCP to Claude Desktop, edit claude_desktop_config.json and add this stanza to the mcpServer section:

    "splunk-mcp": {
      "command": "C:\\path_to_your_python_install\\python.exe",
      "args": [
        "C:\\path_to_this_code\\server.py"
      ]
    }
