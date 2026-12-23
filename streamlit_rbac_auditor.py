import streamlit as st
import pandas as pd
from snowflake.snowpark.context import get_active_session
from collections import defaultdict, deque

st.set_page_config(
    page_title="Snowflake RBAC Grant Graph & Auditor",
    page_icon="🔐",
    layout="wide"
)

session = get_active_session()

SYSTEM_ROLES = {
    "ACCOUNTADMIN",
    "SECURITYADMIN",
    "SYSADMIN",
    "ORGADMIN",
    "USERADMIN",
    "PUBLIC",
    "SNOWFLAKE"
}

st.title("🔐 Snowflake RBAC Grant Graph & Blast-Radius Auditor")
st.caption("Read-only metadata auditor powered by `SNOWFLAKE.ACCOUNT_USAGE`. Nothing leaves your account.")

# --- Sidebar Controls ---
with st.sidebar:
    st.header("⚙️ Filters")
    hide_system = st.toggle("Hide System Roles", value=True, help="Hides ACCOUNTADMIN, SYSADMIN, SECURITYADMIN, USERADMIN, ORGADMIN, PUBLIC, and SNOWFLAKE.")
    st.divider()
    if st.button("🔄 Refresh Metadata Cache"):
        st.cache_data.clear()
        st.rerun()
    st.caption("Note: `ACCOUNT_USAGE` views have a standard Snowflake latency of 2–3 hours.")

# --- Cached Data Loaders ---
@st.cache_data(ttl=600, show_spinner="Loading role hierarchy from ACCOUNT_USAGE...")
def load_role_grants():
    query = """
    SELECT
        GRANTEE_NAME AS CHILD_ROLE,
        NAME AS PARENT_ROLE,
        PRIVILEGE,
        GRANTED_ON,
        TABLE_CATALOG AS DB_NAME,
        TABLE_SCHEMA AS SCHEMA_NAME,
        GRANTED_TO
    FROM SNOWFLAKE.ACCOUNT_USAGE.GRANTS_TO_ROLES
    WHERE DELETED_ON IS NULL
      AND GRANTED_TO = 'ROLE'
    """
    return session.sql(query).to_pandas()

@st.cache_data(ttl=600, show_spinner="Loading user-to-role assignments...")
def load_user_grants():
    query = """
    SELECT
        ROLE AS ROLE_NAME,
        GRANTEE_NAME AS USER_NAME,
        GRANTED_BY
    FROM SNOWFLAKE.ACCOUNT_USAGE.GRANTS_TO_USERS
    WHERE DELETED_ON IS NULL
      AND (EXPIRES_ON IS NULL OR EXPIRES_ON > CURRENT_TIMESTAMP())
    """
    return session.sql(query).to_pandas()

try:
    df_grants_raw = load_role_grants()
    df_users_raw = load_user_grants()
except Exception as e:
    st.error(
        "Could not query `SNOWFLAKE.ACCOUNT_USAGE`. Make sure this app's owner role has "
        "`IMPORTED PRIVILEGES ON DATABASE SNOWFLAKE`."
    )
    st.exception(e)
    st.stop()

# --- Apply System Role Filter ---
def is_visible_role(role_name):
    if pd.isna(role_name):
        return False
    return (not hide_system) or (str(role_name).upper() not in SYSTEM_ROLES)

# Full hierarchy (always kept intact for accurate blast-radius & reverse lookups)
df_hierarchy_all = df_grants_raw[
    (df_grants_raw["GRANTED_ON"] == "ROLE") & (df_grants_raw["PRIVILEGE"] == "USAGE")
][["PARENT_ROLE", "CHILD_ROLE"]].drop_duplicates()

children_map = defaultdict(set)  # parent -> roles inheriting it
parents_map = defaultdict(set)   # child -> roles it inherits from

for _, row in df_hierarchy_all.iterrows():
    p, c = str(row["PARENT_ROLE"]), str(row["CHILD_ROLE"])
    children_map[p].add(c)
    parents_map[c].add(p)

def get_downstream_roles(start_role):
    """All roles that inherit `start_role` (directly or indirectly)."""
    visited = set()
    q = deque([start_role])
    while q:
        curr = q.popleft()
        for child in children_map.get(curr, []):
            if child not in visited:
                visited.add(child)
                q.append(child)
    return visited

def get_upstream_roles(start_role):
    """All roles inherited by `start_role` (directly or indirectly)."""
    visited = set()
    q = deque([start_role])
    while q:
        curr = q.popleft()
        for parent in parents_map.get(curr, []):
            if parent not in visited:
                visited.add(parent)
                q.append(parent)
    return visited

# Filtered views for display
df_hierarchy = df_hierarchy_all[
    df_hierarchy_all["PARENT_ROLE"].apply(is_visible_role)
    & df_hierarchy_all["CHILD_ROLE"].apply(is_visible_role)
]

df_users = df_users_raw[df_users_raw["ROLE_NAME"].apply(is_visible_role)]

all_roles_full = sorted(
    set(df_hierarchy_all["PARENT_ROLE"].dropna().astype(str))
    | set(df_hierarchy_all["CHILD_ROLE"].dropna().astype(str))
    | set(df_users_raw["ROLE_NAME"].dropna().astype(str))
    | set(df_grants_raw["CHILD_ROLE"].dropna().astype(str))
)
all_roles = [r for r in all_roles_full if is_visible_role(r)]

# --- Top KPIs ---
c1, c2, c3, c4 = st.columns(4)
c1.metric("Active Roles (Shown)", len(all_roles))
c2.metric("Role Inheritance Links", len(df_hierarchy))
c3.metric("Direct User-Role Grants", len(df_users))
c4.metric("Object Privileges", len(df_grants_raw[df_grants_raw["GRANTED_ON"] != "ROLE"]))

tab1, tab2, tab3, tab4, tab5 = st.tabs([
    "🕸️ Role Hierarchy Graph",
    "💥 Blast-Radius Simulator",
    "🔍 Who Can Access This Object?",
    "🧹 Orphaned & Unused Roles",
    "📋 Object Grants & Revoke SQL"
])

# --- TAB 1: Interactive Role Hierarchy Graph ---
with tab1:
    st.subheader("Visual Role Inheritance")
    col_left, col_right = st.columns([2, 1])
    with col_left:
        focus_role = st.selectbox(
            "Focus on a role (shows roles it inherits + roles inheriting it):",
            ["-- Show Entire Graph --"] + all_roles
        )
    with col_right:
        max_edges = st.slider("Max edges to draw", 10, 150, 60)

    if focus_role == "-- Show Entire Graph --":
        sub_df = df_hierarchy.head(max_edges)
    else:
        related = {focus_role} | get_upstream_roles(focus_role) | get_downstream_roles(focus_role)
        if hide_system:
            related = {r for r in related if r.upper() not in SYSTEM_ROLES or r == focus_role}
        sub_df = df_hierarchy_all[
            df_hierarchy_all["PARENT_ROLE"].isin(related) & df_hierarchy_all["CHILD_ROLE"].isin(related)
        ].head(max_edges)

    if sub_df.empty:
        st.info("No role inheritance edges found for this selection.")
    else:
        dot_lines = [
            "digraph RBAC {",
            '  rankdir=LR;',
            '  node [shape=box, style="rounded,filled", fillcolor="#F1F5F9", color="#334155", fontname="Sans"];',
            '  edge [color="#64748B"];'
        ]
        if focus_role != "-- Show Entire Graph --":
            safe_focus = focus_role.replace('"', '\\"')
            dot_lines.append(f'  "{safe_focus}" [fillcolor="#DBEAFE", color="#2563EB", penwidth=2];')
        for _, row in sub_df.iterrows():
            p = str(row["PARENT_ROLE"]).replace('"', '\\"')
            c = str(row["CHILD_ROLE"]).replace('"', '\\"')
            dot_lines.append(f'  "{c}" -> "{p}";')
        dot_lines.append("}")
        dot_code = "\n".join(dot_lines)

        try:
            st.graphviz_chart(dot_code, use_container_width=True)
            st.caption("Arrow direction: `Child Role → Parent Role` (Child inherits privileges from Parent).")
        except Exception:
            st.warning("Graphviz package is not enabled in this app. Showing edge table instead:")
            st.dataframe(sub_df, use_container_width=True, hide_index=True)

# --- TAB 2: Blast-Radius Simulator ---
with tab2:
    st.subheader("💥 Blast-Radius Simulator")
    st.write("Pick a role to see every downstream role and user affected if you revoke or modify it.")
    if not all_roles:
        st.info("No roles match your current filter.")
    else:
        target_role = st.selectbox("Select Role to Audit:", all_roles, key="blast_role")

        downstream = get_downstream_roles(target_role)
        upstream = get_upstream_roles(target_role)
        affected_roles = {target_role} | downstream
        affected_users = sorted(
            df_users_raw[df_users_raw["ROLE_NAME"].isin(affected_roles)]["USER_NAME"].dropna().unique().tolist()
        )

        m1, m2, m3 = st.columns(3)
        m1.metric("Upstream Roles Inherited", len(upstream))
        m2.metric("Downstream Roles Affected", len(downstream))
        m3.metric("Users Impacted", len(affected_users))

        col_a, col_b = st.columns(2)
        with col_a:
            st.markdown("**Downstream Roles (Inherit this role):**")
            st.dataframe(pd.DataFrame({"ROLE": sorted(downstream)}), use_container_width=True, hide_index=True)
        with col_b:
            st.markdown("**Users Impacted (Direct or via inheritance):**")
            st.dataframe(pd.DataFrame({"USER_NAME": affected_users}), use_container_width=True, hide_index=True)

# --- TAB 3: Reverse Lookup ("Who Can Access This Object?") ---
with tab3:
    st.subheader("🔍 Who Can Access This Object?")
    st.write("Search any Table, View, Schema, or Database to see every role and user with direct or inherited access.")

    obj_only = df_grants_raw[df_grants_raw["GRANTED_ON"] != "ROLE"].copy()
    obj_only["FQ_NAME"] = obj_only.apply(
        lambda r: (
            f"{r['DB_NAME']}.{r['SCHEMA_NAME']}.{r['PARENT_ROLE']}"
            if pd.notna(r["DB_NAME"]) and pd.notna(r["SCHEMA_NAME"]) and r["GRANTED_ON"] not in ("DATABASE", "SCHEMA")
            else (
                f"{r['DB_NAME']}.{r['PARENT_ROLE']}"
                if pd.notna(r["DB_NAME"]) and r["GRANTED_ON"] == "SCHEMA"
                else str(r["PARENT_ROLE"])
            )
        ),
        axis=1
    )

    f1, f2 = st.columns([1, 2])
    with f1:
        obj_types = sorted(obj_only["GRANTED_ON"].dropna().unique().tolist())
        default_idx = obj_types.index("TABLE") if "TABLE" in obj_types else 0
        sel_type = st.selectbox("Object Type:", obj_types, index=default_idx)
    with f2:
        search_txt = st.text_input("Filter object name (optional):", placeholder="e.g., SALARIES or CUSTOMER")

    filtered_objs = obj_only[obj_only["GRANTED_ON"] == sel_type]
    if search_txt:
        filtered_objs = filtered_objs[
            filtered_objs["FQ_NAME"].str.contains(search_txt, case=False, na=False)
        ]

    unique_obj_names = sorted(filtered_objs["FQ_NAME"].dropna().unique().tolist())

    if not unique_obj_names:
        st.info("No matching objects found.")
    else:
        sel_obj = st.selectbox("Select Object:", unique_obj_names)
        direct_grants = filtered_objs[filtered_objs["FQ_NAME"] == sel_obj][
            ["CHILD_ROLE", "PRIVILEGE"]
        ].drop_duplicates()

        # Expand each directly granted role to all downstream inheriting roles
        access_rows = []
        all_granting_roles = set()
        for _, gr in direct_grants.iterrows():
            d_role = str(gr["CHILD_ROLE"])
            priv = str(gr["PRIVILEGE"])
            if is_visible_role(d_role):
                access_rows.append({"ROLE": d_role, "PRIVILEGE": priv, "ACCESS_TYPE": "Direct"})
            all_granting_roles.add(d_role)
            for child_r in get_downstream_roles(d_role):
                all_granting_roles.add(child_r)
                if is_visible_role(child_r):
                    access_rows.append({
                        "ROLE": child_r,
                        "PRIVILEGE": priv,
                        "ACCESS_TYPE": f"Inherited via {d_role}"
                    })

        df_access_roles = pd.DataFrame(access_rows).drop_duplicates()
        users_with_access = sorted(
            df_users_raw[df_users_raw["ROLE_NAME"].isin(all_granting_roles)]["USER_NAME"]
            .dropna().unique().tolist()
        )

        k1, k2 = st.columns(2)
        k1.metric("Roles with Access (Shown)", len(df_access_roles["ROLE"].unique()) if not df_access_roles.empty else 0)
        k2.metric("Users with Effective Access", len(users_with_access))

        ca, cb = st.columns([2, 1])
        with ca:
            st.markdown("**Roles & Privileges:**")
            st.dataframe(df_access_roles, use_container_width=True, hide_index=True)
        with cb:
            st.markdown("**Users with Access:**")
            st.dataframe(pd.DataFrame({"USER_NAME": users_with_access}), use_container_width=True, hide_index=True)

# --- TAB 4: Orphaned & Unused Roles ---
with tab4:
    st.subheader("🧹 Orphaned & Unused Roles")
    st.write("Roles with **zero direct users** and **zero downstream inheriting roles** (including indirect check).")

    roles_with_users = set(df_users_raw["ROLE_NAME"].dropna().astype(str))
    orphan_rows = []
    for r in all_roles:
        downstream = get_downstream_roles(r)
        has_direct_user = r in roles_with_users
        has_indirect_user = any(dr in roles_with_users for dr in downstream)
        if not has_direct_user and not has_indirect_user:
            obj_grant_count = len(df_grants_raw[
                (df_grants_raw["CHILD_ROLE"] == r) & (df_grants_raw["GRANTED_ON"] != "ROLE")
            ])
            orphan_rows.append({
                "ROLE_NAME": r,
                "DOWNSTREAM_ROLES": len(downstream),
                "OBJECT_PRIVILEGES": obj_grant_count
            })

    df_orphans = pd.DataFrame(orphan_rows)
    if df_orphans.empty:
        st.success("🎉 No orphaned roles found!")
    else:
        st.warning(f"Found **{len(df_orphans)}** custom role(s) with no assigned users (direct or inherited).")
        st.dataframe(df_orphans, use_container_width=True, hide_index=True)

        st.markdown("### Generated `DROP ROLE` Statements (Review before running!)")
        drop_sql = "\n".join([f"DROP ROLE IF EXISTS {r};" for r in df_orphans["ROLE_NAME"].head(50)])
        st.code(drop_sql, language="sql")

# --- TAB 5: Object Grants & Revoke SQL Generator ---
with tab5:
    st.subheader("Object Privileges & Remediation SQL")
    if not all_roles:
        st.info("No roles match your current filter.")
    else:
        obj_role = st.selectbox("Filter privileges granted to role:", all_roles, key="obj_role")
        obj_df = df_grants_raw[
            (df_grants_raw["CHILD_ROLE"] == obj_role) & (df_grants_raw["GRANTED_ON"] != "ROLE")
        ][["PRIVILEGE", "GRANTED_ON", "DB_NAME", "SCHEMA_NAME", "PARENT_ROLE"]].rename(
            columns={"PARENT_ROLE": "OBJECT_NAME"}
        )

        st.dataframe(obj_df, use_container_width=True, hide_index=True)

        if not obj_df.empty:
            st.markdown("### Generated `REVOKE` Statements (Review before running!)")
            sql_lines = []
            for _, r in obj_df.head(50).iterrows():
                priv = r["PRIVILEGE"]
                obj_type = r["GRANTED_ON"]
                obj_name = r["OBJECT_NAME"]
                if pd.notna(r["DB_NAME"]) and pd.notna(r["SCHEMA_NAME"]) and obj_type in ("TABLE", "VIEW", "SEMANTIC_VIEW"):
                    fq_name = f"{r['DB_NAME']}.{r['SCHEMA_NAME']}.{obj_name}"
                else:
                    fq_name = str(obj_name)
                sql_lines.append(f"REVOKE {priv} ON {obj_type} {fq_name} FROM ROLE {obj_role};")
            st.code("\n".join(sql_lines), language="sql")
