import base64
import json
import logging
import os
import urllib.parse
import uuid
from datetime import datetime, timezone

import msal
import requests
from dotenv import load_dotenv
from flask import Flask, jsonify, redirect, render_template, request, session, url_for
from flask_sqlalchemy import SQLAlchemy
from flask_session import Session

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", str(uuid.uuid4()))

app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///app.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
db = SQLAlchemy(app)

app.config["SESSION_TYPE"] = "sqlalchemy"
app.config["SESSION_SQLALCHEMY"] = db
app.config["SESSION_PERMANENT"] = False
app.config["SESSION_USE_SIGNER"] = True
Session(app)

CLIENT_ID = os.environ["AZURE_CLIENT_ID"]
TENANT_ID = os.environ["AZURE_TENANT_ID"]
CLIENT_SECRET = os.environ["AZURE_CLIENT_SECRET"]
AUTHORITY = f"https://login.microsoftonline.com/{TENANT_ID}"
SCOPES = ["User.Read"]
GRAPH_ENDPOINT = "https://graph.microsoft.com/v1.0"

# Databricks AI/BI Dashboard embedding (optional)
DATABRICKS_HOST = os.environ.get("DATABRICKS_HOST", "")
DATABRICKS_DASHBOARD_ID = os.environ.get("DATABRICKS_DASHBOARD_ID", "")
DATABRICKS_SP_CLIENT_ID = os.environ.get("DATABRICKS_SP_CLIENT_ID", "")
DATABRICKS_SP_CLIENT_SECRET = os.environ.get("DATABRICKS_SP_CLIENT_SECRET", "")
DATABRICKS_WORKSPACE_ID = os.environ.get("DATABRICKS_WORKSPACE_ID", "")
DATABRICKS_ENABLED = all([
    DATABRICKS_HOST,
    DATABRICKS_DASHBOARD_ID,
    DATABRICKS_SP_CLIENT_ID,
    DATABRICKS_SP_CLIENT_SECRET,
    DATABRICKS_WORKSPACE_ID,
])

logger = logging.getLogger(__name__)


class User(db.Model):
    __tablename__ = "users"
    oid = db.Column(db.String(36), primary_key=True)
    tid = db.Column(db.String(36))
    display_name = db.Column(db.String(256))
    email = db.Column(db.String(256))
    job_title = db.Column(db.String(256))
    office_location = db.Column(db.String(256))
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    last_seen_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    login_events = db.relationship("LoginEvent", backref="user", lazy=True)
    groups = db.relationship("UserGroup", backref="user", lazy=True)


class UserGroup(db.Model):
    __tablename__ = "user_groups"
    id = db.Column(db.Integer, primary_key=True)
    user_oid = db.Column(db.String(36), db.ForeignKey("users.oid"), nullable=False)
    group_name = db.Column(db.String(256), nullable=False)


class LoginEvent(db.Model):
    __tablename__ = "login_events"
    id = db.Column(db.Integer, primary_key=True)
    user_oid = db.Column(db.String(36), db.ForeignKey("users.oid"), nullable=False)
    logged_in_at = db.Column(
        db.DateTime, default=lambda: datetime.now(timezone.utc), index=True
    )
    ip_address = db.Column(db.String(45))
    user_agent = db.Column(db.String(512))


def _upsert_user_and_log_login(user_data, groups):
    """Persist user profile, refresh groups, and append a login event."""
    oid = user_data["oid"]

    user = db.session.get(User, oid)
    if user is None:
        user = User(oid=oid)
        db.session.add(user)

    user.tid = user_data.get("tid")
    user.display_name = user_data.get("display_name")
    user.email = user_data.get("email")
    user.job_title = user_data.get("job_title")
    user.office_location = user_data.get("office_location")
    user.last_seen_at = datetime.now(timezone.utc)

    # Replace group rows to stay current with Graph
    UserGroup.query.filter_by(user_oid=oid).delete()
    for name in groups:
        db.session.add(UserGroup(user_oid=oid, group_name=name))

    # Append audit log entry
    ip = request.headers.get("X-Forwarded-For", request.remote_addr)
    ua = (request.headers.get("User-Agent") or "")[:512]
    db.session.add(LoginEvent(user_oid=oid, ip_address=ip, user_agent=ua))

    db.session.commit()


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

    try:
        _upsert_user_and_log_login(session["user"], groups)
    except Exception:
        logger.exception("Failed to persist user/login to database")

    return redirect(url_for("profile"))


def _get_databricks_embed_token(external_viewer_id, external_value):
    """Get a Databricks embed token using the 3-step OIDC flow.

    1. Authenticate as SP → all-apis access token
    2. Get tokeninfo for the dashboard + external viewer
    3. Exchange tokeninfo for a scoped embed token
    """
    host = DATABRICKS_HOST.rstrip("/")
    token_url = f"{host}/oidc/v1/token"

    # Step 1: SP client-credentials → all-apis access token
    basic_creds = base64.b64encode(
        f"{DATABRICKS_SP_CLIENT_ID}:{DATABRICKS_SP_CLIENT_SECRET}".encode()
    ).decode()
    step1_resp = requests.post(
        token_url,
        headers={
            "Authorization": f"Basic {basic_creds}",
            "Content-Type": "application/x-www-form-urlencoded",
        },
        data={
            "grant_type": "client_credentials",
            "scope": "all-apis",
        },
        timeout=15,
    )
    step1_resp.raise_for_status()
    sp_access_token = step1_resp.json()["access_token"]

    # Step 2: Get token info for external embedding
    safe_viewer = urllib.parse.quote(external_viewer_id, safe="")
    external_value = urllib.parse.quote(external_value, safe="")
    tokeninfo_url = (
        f"{host}/api/2.0/lakeview/dashboards/"
        f"{DATABRICKS_DASHBOARD_ID}/published/tokeninfo"
        f"?external_viewer_id={safe_viewer}"
        f"&external_value={external_value}"
    )
    print("Token info URL:", tokeninfo_url)  # Debug log
    step2_resp = requests.get(
        tokeninfo_url,
        headers={"Authorization": f"Bearer {sp_access_token}"},
        timeout=15,
    )
    step2_resp.raise_for_status()
    token_info = step2_resp.json()

    params = token_info.copy()
    authorization_details = params.pop("authorization_details", None)
    params.update({
        "grant_type": "client_credentials",
        "authorization_details": json.dumps(authorization_details)
    })

    # Step 3: Exchange tokeninfo for a scoped embed token
    step3_data = {
        #"grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "grant_type": "client_credentials",
        "authorization_details": json.dumps(authorization_details)
        #"subject_token": json.dumps(token_inf),
        #"subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
        #"external_value": external_value,
    }
    step3_resp = requests.post(
        token_url,
        headers={
            "Authorization": f"Basic {basic_creds}",
            "Content-Type": "application/x-www-form-urlencoded",
        },
        data=params,
        timeout=15,
    )
    step3_resp.raise_for_status()
    return step3_resp.json()["access_token"]


@app.route("/api/databricks-embed-token")
def databricks_embed_token():
    user = session.get("user")
    if not user:
        return jsonify({"error": "Not authenticated"}), 401
    if not DATABRICKS_ENABLED:
        return jsonify({"error": "Databricks embedding not configured"}), 503

    external_viewer_id = user.get("email") or user.get("oid") or "anonymous"
    external_value = user.get("oid") or external_viewer_id

    try:
        token = _get_databricks_embed_token(external_viewer_id, external_value)
        return jsonify({"token": token})
    except requests.RequestException:
        logger.exception("Failed to get Databricks embed token")
        return jsonify({"error": "Failed to retrieve dashboard token"}), 503


@app.route("/profile")
def profile():
    user = session.get("user")
    if not user:
        return redirect(url_for("login"))

    recent_logins = []
    try:
        oid = user.get("oid")
        if oid:
            recent_logins = (
                LoginEvent.query
                .filter_by(user_oid=oid)
                .order_by(LoginEvent.logged_in_at.desc())
                .limit(10)
                .all()
            )
    except Exception:
        logger.exception("Failed to query login history")

    return render_template(
        "profile.html",
        user=user,
        recent_logins=recent_logins,
        databricks_enabled=DATABRICKS_ENABLED,
        databricks_host=DATABRICKS_HOST,
        databricks_workspace_id=DATABRICKS_WORKSPACE_ID,
        databricks_dashboard_id=DATABRICKS_DASHBOARD_ID,
    )


@app.route("/logout")
def logout():
    session.clear()
    return redirect(
        f"{AUTHORITY}/oauth2/v2.0/logout"
        f"?post_logout_redirect_uri={url_for('index', _external=True)}"
    )


with app.app_context():
    db.create_all()


if __name__ == "__main__":
    app.run(debug=True)
