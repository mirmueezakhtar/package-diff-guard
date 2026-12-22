import json
import threading
import urllib.error
import urllib.request

import pytest

from package_diff_guard import webapp
from package_diff_guard.dashboard import APP, ACTIONS


@pytest.fixture
def web(tmp_path):
    s = webapp.build(APP, ACTIONS)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{s.server_port}"
    page = urllib.request.urlopen(url).read().decode()
    token = page.split('"token": "')[1].split('"')[0]

    def post(action, body, token=token, **headers):
        r = urllib.request.Request(f"{url}/api/{action}", json.dumps(body).encode(), {"X-Token": token, **headers})
        return json.load(urllib.request.urlopen(r))
    yield post
    s.shutdown()
    s.server_close()


def test_only_the_own_page_gets_an_answer(web):
    tab = APP["tabs"][0]["id"]
    for kw in ({"token": "wrong"}, {"Host": "evil.example"}):
        with pytest.raises(urllib.error.HTTPError) as e:
            web(tab, {}, **kw)
        assert e.value.code == 403
    with pytest.raises(urllib.error.HTTPError):
        web("nothing", {})


def test_empty_forms_say_what_is_missing(web):
    for tab in APP["tabs"]:
        r = web(tab["id"], {})
        assert r.get("error") or r["verdict"]
        assert "Traceback" not in json.dumps(r) and "Error:" not in r.get("error", "")


def test_uploads_stay_in_their_folder():
    with webapp.uploads([{"name": "../../a/b.txt", "data": "aGk="}, {"name": "b.txt", "data": ""}]) as f:
        assert [p.name for p in f] == ["b.txt", "b.txt"] and f[0].read_text() == "hi" and f[0] != f[1]
        where = f[0]
    assert not where.exists()


def test_example(web):
    r = web("registry", {"example": True})
    assert r["verdict"]["title"] == "Stop" and any("child_process" in i["code"] for g in r["groups"] for i in g["items"])


def test_two_files(web):
    import base64

    from package_diff_guard.dashboard import _tgz
    f = lambda text: [{"name": "a.tgz", "data": base64.b64encode(_tgz({"package.json": '{"name":"a","version":"1.0.0"}', "a.js": text})).decode()}]
    assert web("files", {"old": f("1"), "new": f("2")})["verdict"]["title"] == "OK"
    assert "error" in web("files", {"old": f("1"), "new": [{"name": "x.tgz", "data": "aGk="}]})
