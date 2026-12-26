from flask import Flask, make_response, render_template_string

app = Flask(__name__)


@app.route('/')
def index():
    html = """
    <!DOCTYPE html>
    <html>
    <head>
        <title>Vulnerable Test Site</title>
    </head>
    <body>
        <h1>Vulnerable Test Site for WardLint</h1>
        <p>This site deliberately omits security headers and insecurely sets cookies for testing.</p>
    </body>
    </html>
    """
    response = make_response(render_template_string(html))
    response.set_cookie('session_id', '12345')
    return response


if __name__ == '__main__':
    print("Starting Vulnerable Test Site on http://127.0.0.1:5001")
    app.run(host='127.0.0.1', port=5001, debug=False)
