from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import store
from .reporters import to_html


def create_app(db):
    app = FastAPI(title="BibekSec")
    # Blocks DNS rebinding from websites open in your browser.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"])

    def get(scan_id):
        result = store.load(db, scan_id)
        if result is None:
            raise HTTPException(404, "scan not found")
        return result

    def page(scan_id):
        nav = " | ".join(f'<a href="/scans/{i}">#{i} {when}</a>' for i, when in store.history(db))
        return to_html(*get(scan_id), nav=f"<p>{nav}</p>")

    @app.get("/", response_class=HTMLResponse)
    def latest():
        scans = store.history(db)
        return page(scans[0][0]) if scans else "<p>No scans yet. Run a scan with --save.</p>"

    @app.get("/scans/{scan_id}", response_class=HTMLResponse)
    def one(scan_id: int):
        return page(scan_id)

    @app.get("/api/scans")
    def scans():
        return [{"id": i, "created": when} for i, when in store.history(db)]

    @app.get("/api/scans/{scan_id}")
    def detail(scan_id: int):
        findings, errors, files = get(scan_id)
        return {"findings": findings, "errors": errors, "files_scanned": files}

    return app


def serve(db):
    import uvicorn
    uvicorn.run(create_app(db), host="127.0.0.1", port=8000)
