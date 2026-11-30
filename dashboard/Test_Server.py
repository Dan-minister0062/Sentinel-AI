from flask import Flask
app = Flask(__name__)

@app.route('/')
def home():
    return '''
    <html>
        <head><title>SENTINEL AI Test</title></head>
        <body style="background:#1a1f3a; color:white; text-align:center; padding:50px;">
            <h1>🛡️ SENTINEL AI</h1>
            <p>Dashboard is working!</p>
            <p>If you see this, the server is running correctly.</p>
        </body>
    </html>
    '''

@app.route('/api/health')
def health():
    from datetime import datetime
    return {'status': 'healthy', 'timestamp': datetime.now().isoformat()}

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
