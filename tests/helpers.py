"""Rows of the first schema version, which production code reads but no longer writes."""

from common.db import db


def create_review(conn, review_id, campaign_id, user_id, role_id, created_at):
    db.execute(conn.cursor(), """INSERT INTO access_reviews
        (review_id,campaign_id,user_id,role_id,status,created_at) VALUES (?,?,?,?,'PENDING',?)""",
        (review_id, campaign_id, user_id, role_id, created_at))


def link_user_role(conn, user_id, role_id):
    db.execute(conn.cursor(), "INSERT INTO user_roles (user_id,role_id) VALUES (?,?)", (user_id, role_id))


def record_ai_generation(conn, *values):
    db.execute(conn.cursor(), """INSERT INTO ai_generations
        (generation_id,review_id,source,status,model,prompt_version,input_sha256,output_sha256,summary,created_at)
        VALUES (?,?,?,?,?,?,?,?,?,?)""", values)
