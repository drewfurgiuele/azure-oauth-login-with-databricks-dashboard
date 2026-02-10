import os
import uuid

import msal
import requests
from dotenv import load_dotenv
from flask import Flask, redirect, render_template, request, session, url_for

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", str(uuid.uuid4()))

CLIENT_ID = os.environ["AZURE_CLIENT_ID"]
TENANT_ID = os.environ["AZURE_TENANT_ID"]
CLIENT_SECRET = os.environ["AZURE_CLIENT_SECRET"]
AUTHORITY = f"https://login.microsoftonline.com/{TENANT_ID}"
SCOPES = ["User.Read"]
GRAPH_ENDPOINT = "https://graph.microsoft.com/v1.0"


def _build_msal_app():
    return msal.ConfidentialClientApplication(
        CLIENT_ID,
        authority=AUTHORITY,
        client_credential=CLIENT_SECRET,
    )


@app.route("/")
def index():
    return render_template("index.html", user=session.get("user"))


@app.route("/login")
def login():
    msal_app = _build_msal_app()
    flow = msal_app.initiate_auth_code_flow(
        scopes=SCOPES,
        redirect_uri=url_for("callback", _external=True),
    )
    session["auth_flow"] = flow
    return redirect(flow["auth_uri"])


@app.route("/callback")
def callback():
    flow = session.pop("auth_flow", None)
    if flow is None:
        return redirect(url_for("index"))

    msal_app = _build_msal_app()
    result = msal_app.acquire_token_by_auth_code_flow(flow, request.args)

    if "error" in result:
        return render_template(
            "error.html",
            user=None,
            error=result.get("error"),
            error_description=result.get("error_description"),
        )

    access_token = result["access_token"]
    id_claims = result.get("id_token_claims", {})
    headers = {"Authorization": f"Bearer {access_token}"}

    # Fetch user profile from Graph API
    me = requests.get(f"{GRAPH_ENDPOINT}/me", headers=headers, timeout=10).json()

    # Fetch group memberships (gracefully handle insufficient permissions)
    groups = []
    try:
        member_of = requests.get(
            f"{GRAPH_ENDPOINT}/me/memberOf", headers=headers, timeout=10
        )
        if member_of.status_code == 200:
            for entry in member_of.json().get("value", []):
                if entry.get("displayName"):
                    groups.append(entry["displayName"])
    except requests.RequestException:
        pass

    session["user"] = {
        "display_name": me.get("displayName", ""),
        "email": me.get("mail") or me.get("userPrincipalName", ""),
        "job_title": me.get("jobTitle"),
        "office_location": me.get("officeLocation"),
        "oid": id_claims.get("oid"),
        "tid": id_claims.get("tid"),
        "groups": groups,
    }

    return redirect(url_for("profile"))


@app.route("/profile")
def profile():
    user = session.get("user")
    if not user:
        return redirect(url_for("login"))
    return render_template("profile.html", user=user)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(
        f"{AUTHORITY}/oauth2/v2.0/logout"
        f"?post_logout_redirect_uri={url_for('index', _external=True)}"
    )


if __name__ == "__main__":
    app.run(debug=True)
