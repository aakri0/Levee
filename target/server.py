from flask import Flask, request

app = Flask(__name__)


@app.route("/", defaults={"path": ""})
@app.route("/<path:path>")
def echo(path):
    return {
        "ok": True,
        "path": "/" + path,
        "method": request.method,
        "remote": request.remote_addr,
    }


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, threaded=True)
