/* SPDX-License-Identifier: Apache-2.0 */
/* A separate test executable exercises the real frontend with a harmless
 * fixture child. Production cannot override the helper or bypass its root
 * guard. No system policy, password dialog, or privileged helper is invoked. */
#define main octoshield_application_entry
#include "../src/ui/octoshield-gtk.c"
#undef main

#include <stdio.h>
#include <stdlib.h>
#include <gdk-pixbuf/gdk-pixbuf.h>

#define EDIT_FIELDS "\"fields\":[\"network.autoconnect\",\"network.discovery\",\"services.printing\",\"services.bluetooth\"," \
    "\"services.ssh\",\"services.discovery\",\"services.samba\",\"services.remote_desktop\",\"monitor.enabled\"],"

static App test_app;
static gchar *test_executable;

static void access_fixture_recovery(JsonObject *root, const char *reason, gboolean ready)
{
    const char *profile = string_member(root, "profile", "home");
    json_object_set_int_member(root, "checked_at", g_get_real_time() / G_USEC_PER_SEC);
    json_object_set_string_member(root, "assigned_profile", g_str_equal(reason, "unmanaged") ? "unmanaged" : profile);
    json_object_set_boolean_member(root, "managed", !g_str_equal(reason, "unmanaged"));
    json_object_set_boolean_member(root, "ready", ready);
    JsonObject *recovery = json_object_new();
    json_object_set_string_member(recovery, "reason", reason);
    json_object_set_string_member(recovery, "last_result", ready ? "applied" : "failed");
    json_object_set_string_member(recovery, "message", ready ? "Selected firewall verified." : "Requested profile change failed: fixture nftables reload was refused.");
    json_object_set_string_member(recovery, "transaction", "20261025T120000Z-1234");
    json_object_set_boolean_member(recovery, "can_apply", !g_str_equal(reason, "drift"));
    json_object_set_boolean_member(recovery, "can_restore", !g_str_equal(reason, "unmanaged") && !g_str_equal(reason, "drift"));
    json_object_set_boolean_member(recovery, "can_reconcile", g_str_equal(reason, "drift"));
    JsonObject *observed = json_object_new();
    json_object_set_string_member(observed, "state", ready ? "active" : "partial");
    json_object_set_string_member(observed, "summary", ready ? "The selected native firewall policy is verified." : "Native policy differs from the selected profile.");
    json_object_set_object_member(recovery, "observed", observed);
    json_object_set_object_member(root, "recovery", recovery);
}

static JsonObject *access_fixture(const char *profile, const char *reason, gboolean ready)
{
    JsonObject *root = json_object_new();
    json_object_set_string_member(root, "kind", "access");
    json_object_set_string_member(root, "profile", profile);
    json_object_set_string_member(root, "summary", "Fixture permissions; no host changes.");
    json_object_set_array_member(root, "rules", json_array_new());
    access_fixture_recovery(root, reason, ready);
    return root;
}

static void select_access_profile(const char *profile)
{
    for (guint i = 0; i < test_app.profile_ids->len; i++) {
        if (g_str_equal(g_ptr_array_index(test_app.profile_ids, i), profile)) {
            gtk_drop_down_set_selected(test_app.access_profile, i);
            return;
        }
    }
    g_assert_not_reached();
}

static void ready_access_fixture(void)
{
    select_access_profile("home");
    g_autoptr(JsonObject) root = access_fixture("home", "ready", TRUE);
    g_assert_true(show_access(&test_app, root));
}

static void save_widget_png(GtkWidget *widget, const char *path)
{
    if (g_getenv("OCTOSHIELD_TEST_SCREENSHOTS") == NULL)
        return;
    gint64 deadline = g_get_monotonic_time() + 250 * G_TIME_SPAN_MILLISECOND;
    while (g_get_monotonic_time() < deadline) {
        while (g_main_context_iteration(NULL, FALSE))
            ;
        g_usleep(1000);
    }
    int width = gtk_widget_get_width(widget);
    int height = gtk_widget_get_height(widget);
    g_assert_cmpint(width, >, 0);
    g_assert_cmpint(height, >, 0);
    g_autoptr(GdkPaintable) paintable = gtk_widget_paintable_new(widget);
    GtkSnapshot *snapshot = gtk_snapshot_new();
    gdk_paintable_snapshot(paintable, GDK_SNAPSHOT(snapshot), width, height);
    GskRenderNode *node = gtk_snapshot_free_to_node(snapshot);
    g_assert_nonnull(node);
    GskRenderer *renderer = gtk_native_get_renderer(GTK_NATIVE(widget));
    graphene_rect_t viewport = GRAPHENE_RECT_INIT(0, 0, width, height);
    g_autoptr(GdkTexture) texture = gsk_renderer_render_texture(renderer, node, &viewport);
    g_assert_true(gdk_texture_save_to_png(texture, path));
    gsk_render_node_unref(node);
}

static void fixture_text_event(const char *type, gint64 request, const char *text)
{
    g_autoptr(JsonObject) object = json_object_new();
    json_object_set_string_member(object, "type", type);
    json_object_set_int_member(object, "request", request);
    json_object_set_string_member(object, "text", text);
    g_autoptr(JsonNode) node = json_node_new(JSON_NODE_OBJECT);
    json_node_set_object(node, object);
    g_autoptr(JsonGenerator) generator = json_generator_new();
    json_generator_set_root(generator, node);
    g_autofree gchar *line = json_generator_to_data(generator, NULL);
    puts(line);
}

#define OFFLINE_UUID "22222222-2222-2222-2222-222222222222"
#define OFFLINE_TOKEN "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

static int refresh_session_fixture(gboolean privacy)
{
    fputs("{\"type\":\"ready\"}\n", stdout); fflush(stdout);
    char line[8192];
    guint count = 0;
    gboolean saved = FALSE;
    guint saved_reads = 0;
    while (fgets(line, sizeof(line), stdin) != NULL) {
        g_autoptr(JsonParser) parser = json_parser_new();
        if (!json_parser_load_from_data(parser, line, -1, NULL)) return 70;
        JsonObject *request = json_node_get_object(json_parser_get_root(parser));
        gint64 id = json_object_get_int_member(request, "id");
        JsonArray *args = array_member(request, "args");
        if (args != NULL && json_array_get_length(args) == 1 && g_str_equal(json_array_get_string_element(args, 0), "inspect")) {
            gboolean success = privacy || id == 1;
            if (!success) fixture_text_event("log", id, "Inspection failed on private-network");
            printf("{\"type\":\"done\",\"request\":%" G_GINT64_FORMAT ",\"success\":%s,\"change_started\":false}\n", id, success ? "true" : "false");
            printf("{\"type\":\"finished\",\"request\":%" G_GINT64_FORMAT ",\"exit_code\":%d}\n", id, success ? 0 : 1);
            fflush(stdout);
            continue;
        }
        if (args == NULL || json_array_get_length(args) < 2) return 71;
        const char *kind = json_array_get_string_element(args, 0);
        const char *command = json_array_get_string_element(args, 1);
        count++;
        g_usleep(60000); /* Navigate while a genuine asynchronous read is in flight. */
        gboolean success = TRUE;
        if (privacy && g_str_equal(kind, "connections") && g_str_equal(command, "save")) {
            const char *expected[] = {"connections", "save", OFFLINE_UUID, OFFLINE_TOKEN, "keep", "restore", "keep"};
            if (json_array_get_length(args) != G_N_ELEMENTS(expected)) return 80;
            for (guint i = 0; i < G_N_ELEMENTS(expected); i++)
                if (g_strcmp0(json_array_get_string_element(args, i), expected[i])) return 81;
            saved = TRUE;
        } else if (privacy && g_str_equal(kind, "connections") && g_str_equal(command, "list")) {
            if (json_array_get_length(args) == 2) {
                fixture_text_event("data", id, "{\"kind\":\"connections\",\"incomplete\":true,\"next_cursor\":\"" OFFLINE_UUID "\","
                    "\"connections\":[{\"uuid\":\"11111111-1111-1111-1111-111111111111\",\"name\":\"Wired\",\"active\":true,"
                    "\"token\":\"" OFFLINE_TOKEN "\",\"autoconnect\":\"yes\","
                    "\"runtime\":{\"state\":\"unknown\",\"summary\":\"Resolver unavailable\"}}]}");
            } else if (saved && ++saved_reads >= 4) {
                fixture_text_event("data", id, "{\"kind\":\"connections\",\"cursor\":\"" OFFLINE_UUID "\","
                    "\"connections\":[{\"uuid\":\"33333333-3333-3333-3333-333333333333\",\"name\":\"Other\",\"active\":true}],"
                    "\"findings\":[{\"uuid\":\"" OFFLINE_UUID "\",\"field\":\"removed\",\"expected\":\"Present\",\"saved\":\"Absent\"}]}");
            } else {
                if (json_array_get_length(args) != 3 || g_strcmp0(json_array_get_string_element(args, 2), OFFLINE_UUID)) return 82;
                g_autofree gchar *page = g_strdup_printf("{\"kind\":\"connections\",\"profile\":\"office\",\"cursor\":\"" OFFLINE_UUID "\","
                    "\"connections\":[{\"uuid\":\"" OFFLINE_UUID "\",\"name\":\"Workshop\",\"type\":\"ethernet\",\"active\":false,\"review\":%s,"
                    "\"runtime\":{\"state\":\"inactive\",\"summary\":\"Saved settings will be used on the next connection.\"},"
                    "\"autoconnect\":\"no\",\"token\":\"" OFFLINE_TOKEN "\",\"mdns\":\"%s\",\"llmnr\":\"%s\",\"expected\":{\"autoconnect\":\"no\",\"mdns\":\"0\",\"llmnr\":\"0\"}}],"
                    "\"findings\":[%s]}", saved ? "false" : "true", saved ? "0" : "2", saved ? "0" : "2", saved ? "" :
                    "{\"uuid\":\"" OFFLINE_UUID "\",\"field\":\"discovery\",\"expected\":\"Off\",\"saved\":\"On\"}");
                fixture_text_event("data", id, page);
            }
        } else if (g_str_equal(kind, "connections") && g_str_equal(command, "list")) {
            fixture_text_event("data", id, count == 5 ? "{invalid" : "{\"kind\":\"connections\",\"connections\":[]}");
        } else if (g_str_equal(kind, "access") && g_str_equal(command, "list")) {
            const char *profile = json_array_get_length(args) > 2 ? json_array_get_string_element(args, 2) : "office";
            g_autoptr(JsonObject) result = access_fixture(profile, "ready", TRUE);
            g_autoptr(JsonNode) node = json_node_new(JSON_NODE_OBJECT);
            json_node_set_object(node, result);
            g_autoptr(JsonGenerator) generator = json_generator_new();
            json_generator_set_root(generator, node);
            g_autofree gchar *json = json_generator_to_data(generator, NULL);
            fixture_text_event("data", id, json);
        } else if (g_str_equal(kind, "diagnostics") && g_str_equal(command, "show") &&
                   g_str_equal(json_array_get_string_element(args, 2), "containers")) {
            if (json_array_get_length(args) != 5 || g_strcmp0(json_array_get_string_element(args, 4),
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")) return 76;
            fixture_text_event("data", id, count == 1 ?
                "{\"kind\":\"diagnostics\",\"topic\":\"containers\",\"title\":\"Selected service\",\"findings\":[{\"title\":\"demo / web\",\"state\":\"partial\",\"detail\":\"Published beyond localhost\"}]}" :
                "{\"kind\":\"diagnostics\",\"topic\":\"containers\",\"title\":\"Selected service\",\"summary\":\"Service has disappeared\",\"findings\":[]}");
        } else if (g_str_equal(kind, "diagnostics") && g_str_equal(command, "show") &&
                   g_str_equal(json_array_get_string_element(args, 2), "services")) {
            const char *token = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
            gboolean targeted = json_array_get_length(args) == 5;
            if (targeted && g_strcmp0(json_array_get_string_element(args, 4), token)) return 77;
            gboolean fixed = targeted && count >= 3;
            g_autofree gchar *json = g_strdup_printf("{\"kind\":\"diagnostics\",\"topic\":\"services\","
                "\"title\":\"System sharing services\",\"summary\":\"Checking system services assigned to office. Starting a service does not open firewall access.\","
                "\"findings\":[{\"title\":\"cups.service\",\"state\":\"%s\",\"service_token\":\"%s\","
                "\"detail\":\"Expected masked and stopped. Observed %s.\",\"action\":\"%s\"}%s]}",
                fixed ? "active" : "partial", token, fixed ? "masked, inactive" : "enabled, active",
                fixed ? "No change is required for this unit." : "Review the external change with your administrator.",
                targeted ? "" : ",{\"title\":\"ssh.service\",\"state\":\"active\"}");
            fixture_text_event("data", id, json);
        } else if (g_str_equal(kind, "profile") && g_str_equal(command, "create")) {
            if (g_strcmp0(json_array_get_string_element(args, 2), "travel") ||
                g_strcmp0(json_array_get_string_element(args, 3), "office") ||
                json_array_get_length(args) != 5 || g_strcmp0(json_array_get_string_element(args, 4), "preferences")) return 73;
        } else if (g_str_equal(kind, "profile") && g_str_equal(command, "show")) {
            if (g_strcmp0(json_array_get_string_element(args, 2), "travel")) return 74;
            g_autofree gchar *travel = g_strdup_printf("{" EDIT_FIELDS "\"id\":\"travel\",\"assigned\":[],\"usb_count\":0,"
                "\"reviews\":{\"usb\":\"Travel devices · assigned to office\",\"network\":\"Travel connections · assigned to office\"},"
                "\"network\":{\"autoconnect\":%s,\"discovery\":false},\"monitor\":{\"enabled\":true},"
                "\"services\":{\"printing\":\"%s\",\"bluetooth\":\"baseline\",\"ssh\":\"disabled\","
                "\"discovery\":\"disabled\",\"samba\":\"disabled\",\"remote_desktop\":\"disabled\"}}",
                saved ? "false" : "true", saved ? "disabled" : "baseline");
            fixture_text_event("log", id, travel);
        } else if (g_str_equal(kind, "profile") && g_str_equal(command, "save")) {
            if (g_strcmp0(json_array_get_string_element(args, 2), "travel") || json_array_get_length(args) != 5 ||
                g_strcmp0(json_array_get_string_element(args, 3), "true,false,baseline,baseline,disabled,disabled,disabled,disabled,true") ||
                g_strcmp0(json_array_get_string_element(args, 4), "false,false,disabled,baseline,disabled,disabled,disabled,disabled,true")) return 75;
            saved = TRUE;
        } else if (g_str_equal(kind, "profile") && g_str_equal(command, "apply")) {
            fixture_text_event("log", id, "Fixture failed network change; refresh its actual state.");
            success = FALSE;
        } else return 72;
        printf("{\"type\":\"done\",\"request\":%" G_GINT64_FORMAT ",\"success\":%s,\"change_started\":%s}\n", id, success ? "true" : "false", success ? "false" : "true");
        printf("{\"type\":\"finished\",\"request\":%" G_GINT64_FORMAT ",\"exit_code\":%d}\n", id, success ? 0 : 1);
        fflush(stdout);
    }
    return 0;
}

static int fixture(const char *name)
{
    if (g_str_equal(name, "refresh-session") || g_str_equal(name, "privacy-session"))
        return refresh_session_fixture(g_str_equal(name, "privacy-session"));
    if (g_str_equal(name, "access-session")) {
        fputs("{\"type\":\"ready\"}\n", stdout); fflush(stdout);
        char line[8192];
        guint count = 0;
        const char *commands[] = {"recover", "list", "recover", "list", "restore", "list", "reconcile", "list", "revoke", "list"};
        while (fgets(line, sizeof(line), stdin) != NULL) {
            g_autoptr(JsonParser) parser = json_parser_new();
            if (!json_parser_load_from_data(parser, line, -1, NULL) || count >= G_N_ELEMENTS(commands)) return 20;
            JsonObject *request = json_node_get_object(json_parser_get_root(parser));
            gint64 id = json_object_get_int_member(request, "id");
            JsonArray *args = array_member(request, "args");
            const char *command = commands[count++];
            gboolean restore = g_str_equal(command, "restore");
            gboolean revoke = g_str_equal(command, "revoke");
            if (args == NULL || json_array_get_length(args) != (restore ? 2U : revoke ? 4U : 3U) ||
                (revoke && g_strcmp0(json_array_get_string_element(args, 3), "g123-456-789") != 0) ||
                g_strcmp0(json_array_get_string_element(args, 0), "access") != 0 ||
                g_strcmp0(json_array_get_string_element(args, 1), command) != 0 ||
                (!restore && g_strcmp0(json_array_get_string_element(args, 2), "office") != 0)) return 21;
            if (g_str_equal(command, "list")) {
                const char *reason = count == 2 ? "incomplete" : count == 4 ? "ready" : count == 6 ? "unmanaged" : "pending";
                g_autoptr(JsonObject) result = access_fixture("office", reason, count == 4 || count == 6);
                if (count >= 8) {
                    /* A saved edit and its earlier live grant share a group ID. */
                    for (guint i = 0; i < (count == 8 ? 2U : 1U); i++) {
                        JsonObject *rule = json_object_new();
                        json_object_set_string_member(rule, "id", "g123-456-789");
                        json_object_set_string_member(rule, "ports", i ? "80,443" : "8080");
                        json_object_set_string_member(rule, "protocol", "tcp");
                        json_object_set_string_member(rule, "source", "192.168.20.42");
                        json_object_set_string_member(rule, "interface", "wlp2s0");
                        json_object_set_int_member(rule, "expires_at", 0);
                        json_object_set_string_member(rule, "state", i ? "active" : "pending");
                        json_array_add_object_element(array_member(result, "rules"), rule);
                    }
                }
                g_autoptr(JsonNode) node = json_node_new(JSON_NODE_OBJECT);
                json_node_set_object(node, result);
                g_autoptr(JsonGenerator) generator = json_generator_new();
                json_generator_set_root(generator, node);
                g_autofree gchar *json = json_generator_to_data(generator, NULL);
                fixture_text_event("data", id, json);
            } else {
                g_autofree gchar *review = g_strdup_printf("Exact fixture firewall review: access %s%s. Permission draft is not submitted.", command, restore ? "" : " office");
                fixture_text_event("log", id, review);
                printf("{\"type\":\"confirm\",\"request\":%" G_GINT64_FORMAT ",\"id\":1,\"text\":\"Apply this exact firewall operation?\"}\n", id);
                fflush(stdout);
                if (fgets(line, sizeof(line), stdin) == NULL || !json_parser_load_from_data(parser, line, -1, NULL)) return 22;
                JsonObject *answer = json_node_get_object(json_parser_get_root(parser));
                if (g_strcmp0(string_member(answer, "type", ""), "answer") != 0 ||
                    json_object_get_int_member(answer, "request") != id || json_object_get_int_member(answer, "id") != 1 ||
                    !boolean_member(answer, "allow")) return 23;
            }
            gboolean success = count != 1;
            if (!success) fixture_text_event("stderr", id, "Retained fixture error: nftables reload refused after partial changes.");
            printf("{\"type\":\"done\",\"request\":%" G_GINT64_FORMAT ",\"success\":%s,\"change_started\":true}\n", id, success ? "true" : "false");
            printf("{\"type\":\"finished\",\"request\":%" G_GINT64_FORMAT ",\"exit_code\":%d}\n", id, success ? 0 : 1);
            fflush(stdout);
        }
        return 0;
    }
    if (g_str_equal(name, "session")) {
        fputs("{\"type\":\"ready\"}\n", stdout); fflush(stdout);
        char line[8192];
        guint count = 0;
        while (fgets(line, sizeof(line), stdin) != NULL) {
            g_autoptr(JsonParser) parser = json_parser_new();
            if (!json_parser_load_from_data(parser, line, -1, NULL)) return 10;
            JsonObject *request = json_node_get_object(json_parser_get_root(parser));
            gint64 id = json_object_get_int_member(request, "id");
            JsonArray *args = json_object_get_array_member(request, "args");
            if (args == NULL || json_array_get_length(args) != 1) return 11;
            const char *action = json_array_get_string_element(args, 0);
            count++;
            if (!g_str_equal(action, count == 1 ? "status" : "repair")) return 12;
            printf("{\"type\":\"log\",\"request\":%" G_GINT64_FORMAT ",\"text\":\"same session operation %u\"}\n", id, count);
            if (g_str_equal(action, "repair")) {
                printf("{\"type\":\"log\",\"request\":%" G_GINT64_FORMAT ",\"text\":\"Fixture repair preview: remove the retired /etc/sudoers.d/99-octoshield drop-in.\"}\n", id);
                printf("{\"type\":\"confirm\",\"request\":%" G_GINT64_FORMAT ",\"id\":1,\"text\":\"Apply this exact repair?\"}\n", id);
                fflush(stdout);
                if (fgets(line, sizeof(line), stdin) == NULL || !json_parser_load_from_data(parser, line, -1, NULL)) return 13;
                JsonObject *answer = json_node_get_object(json_parser_get_root(parser));
                if (g_strcmp0(json_object_get_string_member(answer, "type"), "answer") != 0 ||
                    json_object_get_int_member(answer, "request") != id ||
                    json_object_get_int_member(answer, "id") != 1 ||
                    !json_object_get_boolean_member(answer, "allow")) return 14;
            }
            printf("{\"type\":\"done\",\"request\":%" G_GINT64_FORMAT ",\"success\":true}\n", id);
            printf("{\"type\":\"stderr\",\"request\":%" G_GINT64_FORMAT ",\"text\":\"late diagnostic after done\"}\n", id);
            printf("{\"type\":\"finished\",\"request\":%" G_GINT64_FORMAT ",\"exit_code\":0}\n", id);
            fflush(stdout);
        }
        return 0;
    }
    if (g_str_equal(name, "oversize")) {
        for (guint i = 0; i < MAX_PROTOCOL_LINE + 10; i++)
            fputc('x', stdout);
        fputc('\n', stdout);
        fputs("{\"type\":\"done\",\"success\":true}\n", stdout);
        return 0;
    }
    fputs("{\"type\":\"log\",\"text\":\"fixture inspection output\"}\n", stdout);
    fputs("fixture stderr diagnostic\n", stderr);
    if (g_str_has_prefix(name, "failure-")) {
        if (g_str_equal(name, "failure-lost-decline")) return 3;
        const gchar *state = g_str_equal(name, "failure-before-change") || g_str_equal(name, "failure-local-declined") ? ",\"change_started\":false" :
                             g_str_equal(name, "failure-after-change") ? ",\"change_started\":true" :
                             g_str_equal(name, "failure-invalid-state") ? ",\"change_started\":\"false\"" :
                             g_str_equal(name, "failure-invalid-after-done") ? ",\"change_started\":false" :
                             g_str_equal(name, "failure-unknown-state") ? "" : ",\"change_started\":true";
        printf("{\"type\":\"done\",\"success\":false%s}\n", state);
        if (g_str_equal(name, "failure-invalid-after-done"))
            fputs("{\"type\":\"log\",\"text\":\"unexpected event after completion\"}\n", stdout);
        if (g_str_has_suffix(name, "-declined")) return 3;
        if (g_str_equal(name, "failure-partial")) return 4;
        if (g_str_equal(name, "failure-unverified")) return 5;
        if (g_str_equal(name, "failure-no-change")) return 6;
        return 1;
    }
    if (g_str_equal(name, "prompts")) {
        fputs("{\"type\":\"log\",\"text\":\"allow id 1234:5678 name <untrusted device>\\nblock all other devices\"}\n", stdout);
        fputs("{\"type\":\"confirm\",\"id\":1,\"text\":\"Review these exact device rules?\"}\n", stdout);
        fflush(stdout);
        char answer[40];
        if (fgets(answer, sizeof(answer), stdin) == NULL || strcmp(answer, "1 yes\n") != 0)
            return 8;
        fputs("{\"type\":\"confirm\",\"id\":2,\"text\":\"Apply the already reviewed fixture?\"}\n", stdout);
        fflush(stdout);
        if (fgets(answer, sizeof(answer), stdin) == NULL || strcmp(answer, "2 yes\n") != 0)
            return 9;
    }
    if (!g_str_equal(name, "missing-done"))
        fputs("{\"type\":\"done\",\"success\":true}\n", stdout);
    return g_str_equal(name, "bad-exit") ? 7 : 0;
}

static gchar *log_text(void)
{
    GtkTextIter start;
    GtkTextIter end;
    gtk_text_buffer_get_bounds(test_app.log, &start, &end);
    return gtk_text_buffer_get_text(test_app.log, &start, &end, FALSE);
}

static void launch_fixture(const char *name)
{
    g_assert_null(test_app.operation);
    Request *request = g_new0(Request, 1);
    request->app = &test_app;
    request->title = g_strdup("Harmless frontend test");
    request->argv = g_new0(gchar *, 4);
    request->argv[0] = g_strdup(test_executable);
    request->argv[1] = g_strdup("--fixture");
    request->argv[2] = g_strdup(name);
    launch_request(request);
    g_assert_nonnull(test_app.operation);
}

/* Match a button click, including the window's dismissal after the signal. */
static void answer_dialog(AdwMessageDialog *dialog, const char *id)
{
    g_assert_true(adw_message_dialog_get_response_enabled(dialog, id));
    adw_message_dialog_response(dialog, id);
    gtk_window_destroy(GTK_WINDOW(dialog));
}

static void drain_operation(gboolean approve)
{
    gint64 deadline = g_get_monotonic_time() + 10 * G_TIME_SPAN_SECOND;
    guint decisions = 0;
    while (test_app.operation != NULL && g_get_monotonic_time() < deadline) {
        while (g_main_context_iteration(NULL, FALSE))
            ;
        if (approve && test_app.confirmation != NULL) {
            if (decisions == 0) {
                GtkWidget *scroll = adw_message_dialog_get_extra_child(test_app.confirmation);
                GtkWidget *view = gtk_scrolled_window_get_child(GTK_SCROLLED_WINDOW(scroll));
                GtkTextBuffer *buffer = gtk_text_view_get_buffer(GTK_TEXT_VIEW(view));
                GtkTextIter start;
                GtkTextIter end;
                gtk_text_buffer_get_bounds(buffer, &start, &end);
                g_autofree gchar *review = gtk_text_buffer_get_text(buffer, &start, &end, FALSE);
                g_assert_nonnull(strstr(review, "allow id 1234:5678 name <untrusted device>"));
                g_assert_nonnull(strstr(review, "block all other devices"));
            }
            decisions++;
            answer_dialog(test_app.confirmation, "accept");
        }
        g_usleep(1000);
    }
    g_assert_null(test_app.operation);
    if (approve)
        g_assert_cmpuint(decisions, ==, 2);
}

static void test_window(void)
{
    g_assert_true(gtk_widget_get_visible(GTK_WIDGET(test_app.window)));
    GtkSelectionModel *pages = gtk_stack_get_pages(test_app.pages);
    g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(pages)), ==, 7);
    g_assert_null(gtk_stack_get_child_by_name(test_app.pages, "monitoring"));
    g_assert_nonnull(gtk_stack_get_child_by_name(test_app.pages, "privacy"));
    g_object_unref(pages);
    g_assert_cmpuint(test_app.operation_widgets->len, >, 25);
}

static GtkWidget *widget_find_label(GtkWidget *widget, const char *text)
{
    if (GTK_IS_LABEL(widget) && g_str_equal(gtk_label_get_text(GTK_LABEL(widget)), text))
        return widget;
    for (GtkWidget *child = gtk_widget_get_first_child(widget); child != NULL; child = gtk_widget_get_next_sibling(child)) {
        GtkWidget *label = widget_find_label(child, text);
        if (label) return label;
    }
    return NULL;
}

static gboolean widget_has_label_text(GtkWidget *widget, const char *text)
{
    return widget_find_label(widget, text) != NULL;
}

static GtkButton *row_button(GtkWidget *row, const char *label)
{
    GtkWidget *text = widget_find_label(row, label);
    g_assert_nonnull(text);
    return GTK_BUTTON(gtk_widget_get_ancestor(text, GTK_TYPE_BUTTON));
}

static void test_group_text_escaping(void)
{
    GtkWidget *page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    g_object_ref_sink(page);
    GtkWidget *group = group_new(page, "Access & <permissions>", "Keep <device> approvals & settings literal.");
    /* Adwaita versions differ in whether property getters retain markup or
     * return rendered text. Check what the actual labels display instead. */
    g_assert_true(widget_has_label_text(group, "Access & <permissions>"));
    g_assert_true(widget_has_label_text(group, "Keep <device> approvals & settings literal."));
    g_object_unref(page);
}

static void test_observed_status_and_overrides(void)
{
    g_autoptr(JsonParser) parser = json_parser_new();
    g_autofree gchar *snapshot = g_strdup_printf(
        "{\"schema\":1,\"checked_at\":%" G_GINT64_FORMAT ","
        "\"profiles\":{\"active\":\"conference\",\"assignments\":{\"firewall\":\"conference\",\"usb\":\"office\"},"
        "\"overrides\":{\"usb\":\"office\"},\"results\":{\"firewall\":{\"status\":\"failed\"}}},"
        "\"controls\":{\"firewall\":{\"state\":\"active\",\"summary\":\"Native firewall is enabled\"},"
        "\"usb\":{\"state\":\"active\",\"summary\":\"Authorization verified\"}},"
        "\"usb\":{\"available\":true,\"state\":\"active\",\"profile\":\"office\",\"pending\":2,\"devices\":[{\"id\":17,\"state\":\"blocked\",\"label\":\"USB device\"}]}}",
        g_get_real_time() / G_USEC_PER_SEC);
    g_assert_true(json_parser_load_from_data(parser, snapshot, -1, NULL));
    JsonObject *root = json_node_get_object(json_parser_get_root(parser));
    JsonObject *live_usb = object_member(root, "usb");
    render_status(&test_app, root, live_usb);
    g_assert_true(test_app.cache_valid);
    g_assert_nonnull(strstr(gtk_label_get_text(test_app.overview_summary), "USB · office"));
    g_assert_nonnull(strstr(gtk_label_get_text(test_app.overview_issues), "USB"));
    g_assert_nonnull(strstr(gtk_label_get_text(test_app.checked_label), "Last checked"));
    g_assert_nonnull(strstr(gtk_label_get_text(test_app.overview_title), "changes incomplete"));
    StatusRow *firewall = g_ptr_array_index(test_app.status_rows, 0);
    StatusRow *usb = g_ptr_array_index(test_app.status_rows, 1);
    g_assert_cmpstr(gtk_label_get_text(firewall->badge), ==, "Protected");
    g_assert_cmpstr(gtk_button_get_label(firewall->review), ==, "Edit rules");
    for (guint i = 0; i < 4; i++) {
        StatusRow *row = g_ptr_array_index(test_app.status_rows, i);
        GtkWidget *menu = GTK_WIDGET(gtk_menu_button_get_popover(row->more));
        g_assert_nonnull(row_button(menu, gtk_button_get_label(row->review)));
        g_assert_nonnull(row_button(menu, "Refresh status"));
        g_assert_nonnull(row_button(menu, "Details…"));
    }
    GtkWidget *actions = GTK_WIDGET(gtk_menu_button_get_popover(firewall->more));
    g_signal_emit_by_name(row_button(actions, "Details…"), "clicked");
    g_assert_nonnull(test_app.result_window);
    g_assert_cmpstr(gtk_window_get_title(test_app.result_window), ==, "Network firewall");
    GtkButton *report = row_button(GTK_WIDGET(test_app.result_window), "Copy diagnostic report");
    g_assert_null(strstr(g_object_get_data(G_OBJECT(report), "report"), "Native firewall"));
    close_result(&test_app);
    g_assert_cmpstr(gtk_label_get_text(usb->badge), ==, "Awaiting approval");
    g_assert_cmpstr(adw_action_row_get_subtitle(usb->row), ==, "office (override)");
    g_assert_cmpstr(adw_action_row_get_subtitle(test_app.assignment_rows[1]), ==, "Assigned to office");
    g_assert_nonnull(strstr(gtk_label_get_text(test_app.usb_pending), "2 blocked devices"));
    g_assert_null(test_app.operation);
    g_assert_null(test_app.preview);
    /* The main observation still reports active after the short USB cache expires. */
    render_status(&test_app, root, NULL);
    g_assert_cmpstr(gtk_label_get_text(usb->badge), ==, "Unable to verify");
    g_assert_false(test_app.usb_cache_valid);
    JsonObject *steps = json_object_new();
    json_object_set_string_member(steps, "firewall", "unverified");
    json_object_set_string_member(steps, "network", "skipped");
    json_object_set_object_member(object_member(root, "profiles"), "switch", steps);
    render_status(&test_app, root, NULL);
    g_assert_nonnull(strstr(gtk_label_get_text(test_app.overview_title), "Switch incomplete"));
    g_assert_nonnull(strstr(gtk_label_get_text(test_app.overview_summary), "Firewall unverified"));
    g_assert_nonnull(strstr(gtk_label_get_text(test_app.overview_summary), "Network skipped"));
    g_assert_cmpstr(gtk_button_get_label(test_app.profile_switch), ==, "Retry switch");
    json_object_set_string_member(steps, "usb", "skipped");
    render_status(&test_app, root, NULL);
    g_assert_cmpstr(gtk_label_get_text(usb->badge), ==, "Unable to verify");
    render_status(&test_app, root, live_usb);
    g_assert_cmpstr(gtk_label_get_text(usb->badge), ==, "Awaiting approval");
    json_object_set_boolean_member(object_member(root, "profiles"), "available", FALSE);
    render_status(&test_app, root, live_usb);
    g_assert_cmpstr(gtk_label_get_text(usb->badge), ==, "Unable to verify");
    g_assert_cmpstr(gtk_label_get_text(firewall->badge), ==, "Unable to verify");
    /* Losing a fresh observation must clear previous positive indicators. */
    render_status(&test_app, NULL, NULL);
    g_assert_false(test_app.cache_valid);
    g_assert_cmpstr(gtk_label_get_text(usb->badge), ==, "Unable to verify");
    g_assert_cmpstr(gtk_label_get_text(firewall->badge), ==, "Unable to verify");
    g_assert_cmpstr(gtk_button_get_label(test_app.profile_switch), ==, "Check again");
}

static void test_incomplete_profile_reopens(void)
{
    g_autoptr(JsonParser) parser = json_parser_new();
    g_assert_true(json_parser_load_from_data(parser,
        "{\"checked_at\":123,\"profiles\":{\"global\":\"conference\",\"active\":\"unmanaged\",\"state\":\"switch_incomplete\","
        "\"assignments\":{\"firewall\":\"conference\",\"usb\":\"conference\",\"network\":\"office\",\"services\":\"office\",\"monitor\":\"office\"},"
        "\"switch\":{\"firewall\":\"verified\",\"usb\":\"verified\",\"network\":\"failed\",\"services\":\"skipped\",\"monitor\":\"skipped\"}}}",
        -1, NULL));
    JsonObject *root = json_node_get_object(json_parser_get_root(parser));
    guint i;
    g_assert_true(g_ptr_array_find_with_equal_func(test_app.profile_ids, "conference", g_str_equal, &i));
    gtk_drop_down_set_selected(test_app.edit_profile, i);
    show_editor(&test_app, TRUE);
    render_status(&test_app, root, NULL);
    AdwPreferencesRow *row = ADW_PREFERENCES_ROW(gtk_list_box_get_row_at_index(test_app.profile_cards, i));
    g_assert_cmpstr(gtk_label_get_text(test_app.overview_title), ==, "Switch incomplete · Conference");
    g_assert_cmpstr(adw_preferences_row_get_title(row), ==, "Conference · Switch incomplete");
    g_assert_cmpstr(gtk_label_get_text(test_app.editor_title), ==, adw_preferences_row_get_title(row));
    g_assert_nonnull(strstr(gtk_label_get_text(test_app.overview_summary), "Network failed. Services skipped. Monitoring skipped."));
    JsonObject *profiles = object_member(root, "profiles");
    json_object_remove_member(profiles, "switch");
    json_object_set_string_member(profiles, "state", "active");
    json_object_set_string_member(profiles, "active", "conference");
    for (guint j = 0; j < G_N_ELEMENTS(main_checks); j++)
        json_object_set_string_member(object_member(profiles, "assignments"), main_checks[j].key, "conference");
    render_status(&test_app, root, NULL);
    g_assert_cmpstr(adw_preferences_row_get_title(row), ==, "Conference · Active");
    g_assert_cmpstr(gtk_label_get_text(test_app.editor_title), ==, adw_preferences_row_get_title(row));
    g_assert_cmpstr(gtk_label_get_text(test_app.overview_title), ==, "Conference");
    show_editor(&test_app, FALSE);
    render_status(&test_app, NULL, NULL);
}

static void test_profile_catalog_selection(void)
{
    g_autoptr(JsonParser) parser = json_parser_new();
    g_assert_true(json_parser_load_from_data(parser, "{\"checked_at\":123,\"profiles\":{\"active\":\"office\"}}", -1, NULL));
    render_status(&test_app, json_node_get_object(json_parser_get_root(parser)), NULL);
    g_assert_cmpstr(gtk_label_get_text(test_app.overview_title), ==, "Office");
    g_assert_cmpstr(gtk_button_get_label(test_app.profile_switch), ==, "Switch profile");
    g_assert_null(test_app.global_profile);
    guint selectors = test_app.profile_selectors->len;
    switch_profile_clicked(test_app.profile_switch, &test_app);
    g_assert_nonnull(test_app.preview);
    g_assert_cmpstr(adw_message_dialog_get_default_response(test_app.preview), ==, "cancel");
    g_assert_cmpstr(selected_profile(&test_app, test_app.global_profile), ==, "office");
    g_assert_true(json_parser_load_from_data(parser, "[{\"id\":\"conference\",\"name\":\"Conference\"},{\"id\":\"client-visit\",\"name\":\"Client visit\"},{\"id\":\"home\",\"name\":\"Home\"},{\"id\":\"office\",\"name\":\"Office\"},{\"id\":\"public\",\"name\":\"Public\"}]", -1, NULL));
    update_catalog(&test_app, json_node_get_array(json_parser_get_root(parser)));
    g_assert_cmpuint(test_app.profile_ids->len, ==, 5);
    g_assert_cmpstr(selected_profile(&test_app, test_app.global_profile), ==, "office");
    g_assert_cmpuint(gtk_drop_down_get_selected(test_app.global_profile), ==, 3);
    g_assert_true(json_parser_load_from_data(parser, "[{\"id\":\"../escape\",\"name\":\"Invalid\"}]", -1, NULL));
    update_catalog(&test_app, json_node_get_array(json_parser_get_root(parser)));
    g_assert_cmpuint(test_app.profile_ids->len, ==, 5);
    gtk_window_close(GTK_WINDOW(test_app.preview));
    g_assert_null(test_app.global_profile);
    g_assert_null(test_app.operation);
    g_assert_cmpuint(test_app.profile_selectors->len, ==, selectors);
    g_assert_true(json_parser_load_from_data(parser, "{\"checked_at\":124,\"profiles\":{\"active\":\"unmanaged\"}}", -1, NULL));
    render_status(&test_app, json_node_get_object(json_parser_get_root(parser)), NULL);
    g_assert_cmpstr(gtk_button_get_label(test_app.profile_switch), ==, "Choose profile");
    switch_profile_clicked(test_app.profile_switch, &test_app);
    g_assert_null(selected_profile(&test_app, test_app.global_profile));
    g_assert_false(adw_message_dialog_get_response_enabled(test_app.preview, "review"));
    gtk_drop_down_set_selected(test_app.global_profile, 3);
    g_assert_true(adw_message_dialog_get_response_enabled(test_app.preview, "review"));
    render_status(&test_app, NULL, NULL);
    g_assert_false(adw_message_dialog_get_response_enabled(test_app.preview, "review"));
    gtk_window_close(GTK_WINDOW(test_app.preview));
}

static void test_recovery_activity(void)
{
    GtkWidget *activity = gtk_widget_get_ancestor(GTK_WIDGET(test_app.history), ADW_TYPE_PREFERENCES_GROUP);
    GtkWidget *alerts = gtk_widget_get_next_sibling(activity);
    GtkWidget *restore = gtk_widget_get_next_sibling(alerts);
    g_assert_true(gtk_widget_is_ancestor(GTK_WIDGET(test_app.monitor_counts), alerts));
    g_assert_true(gtk_widget_get_next_sibling(test_app.unfinished) == activity);
    g_assert_true(GTK_IS_EXPANDER(restore));
    g_assert_false(gtk_expander_get_expanded(GTK_EXPANDER(restore)));
    gtk_expander_set_expanded(GTK_EXPANDER(restore), TRUE);
    g_assert_true(gtk_widget_is_ancestor(GTK_WIDGET(test_app.restore_rows[0]), restore));
    g_assert_true(widget_has_label_text(restore, "Restore all…"));
    gtk_expander_set_expanded(GTK_EXPANDER(restore), FALSE);
    g_autoptr(JsonParser) parser = json_parser_new();
    const char *data = "{\"records\":[{\"id\":\"20261012T120000Z-123\",\"action\":\"profile apply office network\",\"outcome\":\"Partial\"}],\"incomplete\":true}";
    g_assert_true(json_parser_load_from_data(parser, data, -1, NULL));
    JsonObject *root = json_node_get_object(json_parser_get_root(parser));
    g_assert_true(show_activity(&test_app, root));
    GtkListBoxRow *row = gtk_list_box_get_row_at_index(test_app.history, 0);
    g_assert_nonnull(row);
    g_assert_cmpstr(adw_preferences_row_get_title(ADW_PREFERENCES_ROW(row)), ==, "Profile apply office network");
    g_assert_nonnull(strstr(adw_action_row_get_subtitle(ADW_ACTION_ROW(row)), "2026-10-12  12:00:00 UTC · Partial"));
    g_assert_nonnull(strstr(gtk_label_get_text(test_app.history_note), "verified"));
    g_assert_false(adw_preferences_row_get_use_markup(ADW_PREFERENCES_ROW(row)));
    select_page(&test_app, "recovery");
    select_page(&test_app, "overview");
    json_object_set_string_member(json_array_get_object_element(array_member(root, "records"), 0), "id", "../../etc/passwd");
    g_assert_false(show_activity(&test_app, root));
    g_assert_null(gtk_list_box_get_row_at_index(test_app.history, 0));
    const char *partial = "{\"checked_at\":1,\"profiles\":{\"active\":\"office\",\"assignments\":{\"network\":\"office\"},"
        "\"results\":{\"network\":{\"status\":\"pending\"}}},"
        "\"controls\":{\"network\":{\"summary\":\"Saved settings differ from the profile.\"}}}";
    g_assert_true(json_parser_load_from_data(parser, partial, -1, NULL));
    render_status(&test_app, json_node_get_object(json_parser_get_root(parser)), NULL);
    g_assert_true(gtk_widget_get_visible(test_app.unfinished));
    for (guint i = 0; i < G_N_ELEMENTS(main_checks); i++) {
        gboolean network = g_str_equal(main_checks[i].key, "network");
        g_assert_cmpint(gtk_widget_get_visible(GTK_WIDGET(test_app.unfinished_rows[i])), ==, network);
        if (network) {
            g_assert_nonnull(strstr(adw_action_row_get_subtitle(test_app.restore_rows[i]), "office"));
            g_assert_nonnull(strstr(adw_action_row_get_subtitle(test_app.unfinished_rows[i]), "Saved settings differ"));
        }
    }
    render_status(&test_app, NULL, NULL);
    g_assert_false(gtk_widget_get_visible(test_app.unfinished));
}

static void test_repair_status_and_removed_control(void)
{
    for (gsize i = 0; i < G_N_ELEMENTS(actions); i++) g_assert_cmpstr(actions[i].id, !=, "sudo");
    const Action *action = find_action("repair");
    g_assert_nonnull(action);
    g_assert_true(action->privileged);
    g_assert_true(action->changes);
    StatusRow *repair_row = NULL;
    for (guint i = 0; i < test_app.status_rows->len; i++) {
        StatusRow *row = g_ptr_array_index(test_app.status_rows, i);
        g_assert_false(g_str_equal(row->section, "controls") && g_str_equal(row->key, "sudo"));
        if (g_str_equal(row->section, "recovery") && g_str_equal(row->key, "repairs")) repair_row = row;
    }
    g_assert_nonnull(repair_row);
    g_assert_true(widget_has_label_text(gtk_stack_get_child_by_name(test_app.pages, "recovery"), "Repair system"));
    g_autoptr(JsonParser) parser = json_parser_new();
    g_autofree gchar *snapshot = g_strdup_printf("{\"schema\":1,\"checked_at\":%" G_GINT64_FORMAT ",\"controls\":{\"firewall\":{\"state\":\"active\",\"summary\":\"Firewall remains inspected\"}}}", g_get_real_time() / G_USEC_PER_SEC);
    g_assert_true(json_parser_load_from_data(parser, snapshot, -1, NULL));
    JsonObject *root = json_node_get_object(json_parser_get_root(parser));
    render_status(&test_app, root, NULL);
    g_assert_true(test_app.cache_valid);
    g_assert_cmpstr(gtk_label_get_text(repair_row->badge), ==, "Needs review");
    g_assert_nonnull(strstr(adw_action_row_get_subtitle(repair_row->row), "Refresh"));
    g_assert_false(gtk_widget_get_visible(test_app.repair_action));
    JsonObject *recovery = json_object_new();
    JsonObject *repairs = json_object_new();
    json_object_set_object_member(root, "recovery", recovery);
    json_object_set_object_member(recovery, "repairs", repairs);
    const struct { const char *state; const char *badge; } cases[] = {
        {"active", "Up to date"}, {"partial", "Repair available"}, {"unknown", "Needs review"}
    };
    for (gsize i = 0; i < G_N_ELEMENTS(cases); i++) {
        json_object_set_string_member(repairs, "state", cases[i].state);
        json_object_set_string_member(repairs, "summary", "Inspect <retired> settings & recovery evidence.");
        render_status(&test_app, root, NULL);
        g_assert_cmpstr(gtk_label_get_text(repair_row->badge), ==, cases[i].badge);
        g_assert_cmpint(gtk_widget_get_visible(test_app.repair_action), ==, g_str_equal(cases[i].state, "partial"));
        g_assert_cmpstr(adw_action_row_get_subtitle(repair_row->row), ==, "Inspect <retired> settings & recovery evidence.");
        g_assert_false(adw_preferences_row_get_use_markup(ADW_PREFERENCES_ROW(repair_row->row)));
    }
    json_object_set_string_member(repairs, "state", "active");
    json_object_set_int_member(repairs, "summary", 10);
    render_status(&test_app, root, NULL);
    g_assert_cmpstr(gtk_label_get_text(repair_row->badge), ==, "Needs review");
    g_assert_nonnull(strstr(adw_action_row_get_subtitle(repair_row->row), "Refresh"));
    g_assert_false(gtk_widget_get_visible(test_app.repair_action));
    json_object_set_string_member(repairs, "state", "complete");
    json_object_set_string_member(repairs, "summary", "Invalid state must not claim success.");
    render_status(&test_app, root, NULL);
    g_assert_cmpstr(gtk_label_get_text(repair_row->badge), ==, "Needs review");
    render_status(&test_app, NULL, NULL);
    g_assert_cmpstr(gtk_label_get_text(repair_row->badge), ==, "Needs review");
    g_assert_null(test_app.operation);
}

static void test_data_models(void)
{
    g_autoptr(JsonParser) parser = json_parser_new();
    g_assert_true(json_parser_load_from_data(parser, "[{\"id\":22,\"state\":\"blocked\",\"name\":\"<b>untrusted keyboard</b>\"},{\"id\":0,\"name\":\"invalid\"}]", -1, NULL));
    show_usb_devices(&test_app, json_node_get_array(json_parser_get_root(parser)));
    g_assert_nonnull(gtk_list_box_get_row_at_index(test_app.usb_devices, 0));
    g_assert_null(gtk_list_box_get_row_at_index(test_app.usb_devices, 1));
    UsbDevice *device = g_object_get_data(G_OBJECT(gtk_list_box_get_row_at_index(test_app.usb_devices, 0)), "usb-device");
    g_assert_cmpstr(device->id, ==, "22");
    g_assert_cmpstr(device->name, ==, "<b>untrusted keyboard</b>");
    Operation operation = {.app = &test_app, .inspection = RELEASE_INSPECTION, .title = "Translated inspection"};
    test_app.operation = &operation;
    handle_data_log(&test_app, "{\"current\":\"1.1.0\",\"latest\":\"1.2.0\",\"message\":\"Update available\",\"download_url\":\"https://evil.invalid/package.deb\"}");
    g_assert_cmpstr(gtk_link_button_get_uri(test_app.update_link), ==, "https://github.com/octoleo/octoshield/releases/latest");
    g_assert_nonnull(strstr(gtk_label_get_text(test_app.update_status), "1.2.0"));
    handle_data_log(&test_app, "{\"status\":\"available\",\"available\":true,\"platform\":\"ubuntu26.04/amd64\",\"latest\":\"2.1.0\","
        "\"download_url\":\"https://github.com/octoleo/octoshield/releases/download/v2.1.0/octoshield_2.1.0_ubuntu26.04_amd64.deb\"}");
    g_assert_true(g_str_has_suffix(gtk_link_button_get_uri(test_app.update_link), "ubuntu26.04_amd64.deb"));
    release_reset(&test_app, "Checking…");
    g_assert_cmpstr(gtk_button_get_label(GTK_BUTTON(test_app.update_link)), ==, "View releases");
    handle_data_log(&test_app, "{\"status\":\"error\",\"message\":\"Offline\"}");
    g_assert_cmpstr(gtk_label_get_text(test_app.update_status), ==, "Offline");
    g_assert_cmpstr(gtk_link_button_get_uri(test_app.update_link), ==, "https://github.com/octoleo/octoshield/releases/latest");
    operation.inspection = NO_INSPECTION;
    /* Unrelated device/log output must never alter update controls. */
    operation.title = "Apply profile";
    handle_data_log(&test_app, "{\"current\":\"fake\",\"latest\":\"fake\",\"message\":\"fake\"}");
    g_assert_null(strstr(gtk_label_get_text(test_app.update_status), "fake"));
    test_app.operation = NULL;
    render_status(&test_app, NULL, NULL);
    update_actions(&test_app);
}

static void test_preference_fields(void)
{
    guint office;
    g_assert_true(g_ptr_array_find_with_equal_func(test_app.profile_ids, "office", g_str_equal, &office));
    gtk_drop_down_set_selected(test_app.edit_profile, office);
    Operation operation = {.app = &test_app, .inspection = PROFILE_INSPECTION, .title = "Inspection",
                           .profile_target = "office", .editor_revision = test_app.editor_revision};
    test_app.operation = &operation;
    const char *profile = "{" EDIT_FIELDS "\"id\":\"office\",\"network\":{\"autoconnect\":true,\"discovery\":false},"
        "\"services\":{\"printing\":\"baseline\",\"bluetooth\":\"baseline\",\"ssh\":\"disabled\","
        "\"discovery\":\"disabled\",\"samba\":\"disabled\",\"remote_desktop\":\"disabled\"},\"monitor\":{\"enabled\":true}}";
    handle_data_log(&test_app, profile);
    g_autoptr(JsonParser) parser = json_parser_new();
    g_assert_true(json_parser_load_from_data(parser, profile, -1, NULL));
    JsonArray *fields = array_member(json_node_get_object(json_parser_get_root(parser)), "fields");
    for (guint i = 0; i < json_array_get_length(fields); i++) {
        const char *field = json_array_get_string_element(fields, i);
        GtkDropDown *choice = g_hash_table_lookup(test_app.setting_choices, field);
        guint original = gtk_drop_down_get_selected(choice);
        gtk_drop_down_set_selected(choice, original == 0 ? 1 : 0);
        g_autoptr(GString) before = g_string_new(NULL);
        g_autoptr(GString) after = g_string_new(NULL);
        g_assert_true(preference_values(&test_app, before, after));
        g_auto(GStrv) a = g_strsplit(before->str, ",", -1);
        g_auto(GStrv) b = g_strsplit(after->str, ",", -1);
        g_assert_cmpuint(g_strv_length(a), ==, json_array_get_length(fields));
        g_assert_cmpuint(g_strv_length(b), ==, g_strv_length(a));
        for (guint j = 0; a[j]; j++) g_assert_cmpint(g_str_equal(a[j], b[j]), ==, i != j);
        gtk_drop_down_set_selected(choice, original);
        g_assert_false(test_app.profile_dirty);
    }
    json_node_set_string(json_array_get_element(fields, 3), "services.printing");
    g_assert_false(preference_order(&test_app, fields));
    json_node_set_string(json_array_get_element(fields, 3), "services.unrecognized");
    g_assert_false(preference_order(&test_app, fields));
    test_app.operation = NULL;
    reset_profile_choices(&test_app);
}

static void test_profile_choice_freshness(void)
{
    for (guint i = 0; i < test_app.profile_ids->len; i++)
        if (g_str_equal(g_ptr_array_index(test_app.profile_ids, i), "home")) gtk_drop_down_set_selected(test_app.edit_profile, i);
    GtkDropDown *automatic = g_hash_table_lookup(test_app.setting_choices, "network.autoconnect");
    GtkDropDown *ssh = g_hash_table_lookup(test_app.setting_choices, "services.ssh");
    Operation operation = {.app = &test_app, .inspection = PROFILE_INSPECTION, .title = "Translated inspection",
                           .profile_target = "home", .editor_revision = test_app.editor_revision};
    test_app.operation = &operation;
    const char *known = "{\"id\":\"home\",\"network\":{\"autoconnect\":true},\"services\":{\"ssh\":\"enabled\"}}";
    handle_data_log(&test_app, known);
    g_assert_cmpuint(gtk_drop_down_get_selected(automatic), ==, 0);
    g_assert_cmpuint(gtk_drop_down_get_selected(ssh), ==, 0);
    handle_data_log(&test_app, "{\"id\":\"home\"}");
    g_assert_null(gtk_drop_down_get_model(automatic));
    g_assert_null(gtk_drop_down_get_model(ssh));
    g_assert_cmpuint(gtk_drop_down_get_selected(automatic), ==, GTK_INVALID_LIST_POSITION);
    g_assert_cmpuint(gtk_drop_down_get_selected(ssh), ==, GTK_INVALID_LIST_POSITION);
    handle_data_log(&test_app, known);
    test_app.operation = NULL;
    for (guint i = 0; i < test_app.profile_ids->len; i++)
        if (g_str_equal(g_ptr_array_index(test_app.profile_ids, i), "office")) gtk_drop_down_set_selected(test_app.edit_profile, i);
    g_assert_null(gtk_drop_down_get_model(automatic));
    g_assert_null(gtk_drop_down_get_model(ssh));
    g_assert_cmpuint(gtk_drop_down_get_selected(automatic), ==, GTK_INVALID_LIST_POSITION);
    g_assert_cmpuint(gtk_drop_down_get_selected(ssh), ==, GTK_INVALID_LIST_POSITION);
    g_assert_cmpstr(adw_action_row_get_subtitle(test_app.editor_permissions), ==, "");
    g_assert_false(test_app.profile_dirty);
    save_preferences(NULL, &test_app);
    g_assert_null(test_app.preview);
    g_assert_null(test_app.operation);
    update_actions(&test_app);
}

static void receive_data_chunks(Operation *operation, const char *json)
{
    Reader reader = {operation, NULL, g_byte_array_new(), TRUE, FALSE, FALSE};
    for (gsize offset = 0; offset < strlen(json); offset += 4096) {
        g_autofree gchar *chunk = g_strndup(json + offset, MIN((gsize)4096, strlen(json) - offset));
        g_autoptr(JsonBuilder) builder = json_builder_new();
        json_builder_begin_object(builder);
        json_builder_set_member_name(builder, "type"); json_builder_add_string_value(builder, "log");
        json_builder_set_member_name(builder, "text"); json_builder_add_string_value(builder, chunk);
        json_builder_end_object(builder);
        g_autoptr(JsonNode) root = json_builder_get_root(builder);
        g_autoptr(JsonGenerator) generator = json_generator_new();
        json_generator_set_root(generator, root);
        g_autofree gchar *event = json_generator_to_data(generator, NULL);
        g_byte_array_set_size(reader.line, 0);
        g_byte_array_append(reader.line, (const guint8 *)event, strlen(event));
        handle_line(&reader);
    }
    g_byte_array_unref(reader.line);
    g_assert_false(operation->data_seen);
    g_assert_cmpstr(operation->data_output->str, ==, json);
    handle_data_log(&test_app, operation->data_output->str);
    g_assert_true(operation->data_seen);
}

static void test_large_data_records(void)
{
    guint office;
    g_assert_true(g_ptr_array_find_with_equal_func(test_app.profile_ids, "office", g_str_equal, &office));
    gtk_drop_down_set_selected(test_app.edit_profile, office);
    Operation operation = {.app = &test_app, .inspection = PROFILE_INSPECTION, .title = "Translated inspection", .review = g_string_new(NULL),
                           .data_output = g_string_new(NULL), .profile_target = "office", .editor_revision = test_app.editor_revision};
    test_app.operation = &operation;
    GString *profile = g_string_new("{\"id\":\"office\",\"name\":\"Office\",\"firewall\":{\"rules\":[");
    for (guint i = 0; i < 80; i++)
        g_string_append_printf(profile, "%s{\"id\":\"r1791830500-123-%u\",\"port\":443,\"protocol\":\"tcp\",\"source\":\"192.168.1.0/24\",\"interface\":\"wlan0\",\"expires_at\":0}", i > 0 ? "," : "", i);
    g_string_append(profile, "]}}");
    g_assert_cmpuint(profile->len, >, 4096);
    receive_data_chunks(&operation, profile->str);
    g_assert_cmpstr(adw_action_row_get_subtitle(test_app.editor_permissions), ==, "80 saved");
    g_assert_true(widget_has_label_text(GTK_WIDGET(test_app.editor_permissions), "View rules"));
    g_string_free(profile, TRUE);
    GString *devices = g_string_new("[");
    for (guint i = 0; i < 100; i++)
        g_string_append_printf(devices, "%s{\"id\":%u,\"state\":\"blocked\",\"name\":\"USB device with a keyboard interface\"}", i > 0 ? "," : "", i + 1);
    g_string_append_c(devices, ']');
    g_assert_cmpuint(devices->len, >, 4096);
    g_autoptr(JsonParser) parser = json_parser_new();
    g_assert_true(json_parser_load_from_data(parser, devices->str, -1, NULL));
    show_usb_devices(&test_app, json_node_get_array(json_parser_get_root(parser)));
    g_assert_nonnull(gtk_list_box_get_row_at_index(test_app.usb_devices, 99));
    g_assert_null(gtk_list_box_get_row_at_index(test_app.usb_devices, 100));
    g_string_free(devices, TRUE);
    g_string_free(operation.review, TRUE);
    g_string_free(operation.data_output, TRUE);
    test_app.operation = NULL;
    render_status(&test_app, NULL, NULL);
    update_actions(&test_app);
}

static void test_accounts_entry(void)
{
    /* Match the upstream GNOME 46/50 Users desktop entry without launching a
     * password UI or forwarding user-supplied arguments. */
    g_assert_cmpstr(accounts_argv[0], ==, "/usr/bin/gnome-control-center");
    g_assert_cmpstr(accounts_argv[1], ==, "system");
    g_assert_cmpstr(accounts_argv[2], ==, "users");
    g_assert_null(accounts_argv[3]);
}

static void test_brand_resources_and_theme(void)
{
    const char *icons[] = {BRAND_RESOURCE_LIGHT, BRAND_RESOURCE_DARK};
    for (gsize i = 0; i < G_N_ELEMENTS(icons); i++) {
        g_autoptr(GdkPixbuf) icon = gdk_pixbuf_new_from_resource(icons[i], NULL);
        g_assert_nonnull(icon);
        g_assert_true(gdk_pixbuf_get_has_alpha(icon));
        g_assert_cmpint(gdk_pixbuf_get_width(icon), ==, 512);
        g_assert_cmpint(gdk_pixbuf_get_height(icon), ==, 512);
        const guchar *pixels = gdk_pixbuf_read_pixels(icon);
        int stride = gdk_pixbuf_get_rowstride(icon);
        for (int y = 0; y < 512; y += 511)
            for (int x = 0; x < 512; x += 511)
                g_assert_cmpint(pixels[y * stride + 4 * x + 3], ==, 0);
        g_assert_cmpint(pixels[256 * stride + 4 * 256 + 3], ==, 255);
    }
    g_assert_cmpuint(test_app.brand_pictures->len, ==, 3);
    g_assert_cmpint(adw_style_manager_get_color_scheme(test_app.style_manager), ==, ADW_COLOR_SCHEME_DEFAULT);
    adw_style_manager_set_color_scheme(test_app.style_manager, ADW_COLOR_SCHEME_FORCE_LIGHT);
    g_assert_false(adw_style_manager_get_dark(test_app.style_manager));
    g_autoptr(GPtrArray) light_pictures = g_ptr_array_new_with_free_func(g_object_unref);
    for (guint i = 0; i < test_app.brand_pictures->len; i++) {
        GtkImage *picture = g_ptr_array_index(test_app.brand_pictures, i);
        GdkPaintable *paintable = gtk_image_get_paintable(picture);
        g_assert_nonnull(paintable);
        g_assert_cmpint(gdk_paintable_get_intrinsic_width(paintable), >, 0);
        g_ptr_array_add(light_pictures, g_object_ref(paintable));
    }
    adw_style_manager_set_color_scheme(test_app.style_manager, ADW_COLOR_SCHEME_FORCE_DARK);
    g_assert_true(adw_style_manager_get_dark(test_app.style_manager));
    for (guint i = 0; i < test_app.brand_pictures->len; i++) {
        GtkImage *picture = g_ptr_array_index(test_app.brand_pictures, i);
        GdkPaintable *paintable = gtk_image_get_paintable(picture);
        g_assert_nonnull(paintable);
        g_assert_true(paintable != g_ptr_array_index(light_pictures, i));
    }
    adw_style_manager_set_color_scheme(test_app.style_manager, ADW_COLOR_SCHEME_DEFAULT);
}

static void test_monitor_and_review(void)
{
    App *app = &test_app;
    g_autoptr(JsonParser) parser = json_parser_new();
    g_assert_true(json_parser_load_from_data(parser,
        "{\"controls\":{\"monitor\":{\"state\":\"partial\",\"summary\":\"Inspect the service\"}},"
        "\"monitoring\":{\"checked_at\":1700000000,\"running\":true,\"auth\":\"7\",\"firewall\":\"5\",\"usb\":\"8\"}}", -1, NULL));
    show_monitoring(app, json_node_get_object(json_parser_get_root(parser)));
    g_assert_nonnull(strstr(gtk_label_get_text(app->monitor_counts), "Authentication 7"));
    g_assert_cmpstr(gtk_button_get_label(GTK_BUTTON(app->collector_toggle)), ==, "Disable…");
    desktop_preference(app, "disabled");
    g_assert_cmpstr(gtk_button_get_label(GTK_BUTTON(app->notify_toggle)), ==, "Enable…");
    desktop_preference(app, "enabled");
    g_assert_cmpstr(gtk_button_get_label(GTK_BUTTON(app->notify_toggle)), ==, "Disable…");
    select_page(app, "protections");
    select_page(app, "overview");
    show_monitoring(app, NULL);
    desktop_preference(app, "");
    g_assert_false(gtk_widget_get_visible(app->collector_toggle));
    g_assert_false(gtk_widget_get_visible(app->notify_toggle));
    g_assert_null(strstr(gtk_label_get_text(app->monitor_counts), "Authentication 7"));
    char *args[] = {"octoshield-gtk", "--review", "monitor", NULL};
    app->alert_topic = notification_topic(3, args);
    g_assert_cmpstr(app->alert_topic, ==, "monitor");
    review_notification(app);
    g_assert_cmpstr(gtk_stack_get_visible_child_name(app->pages), ==, "protections");
    args[2] = "apply";
    g_assert_null(notification_topic(3, args));
    args[2] = "containers";
    args[3] = "../../private";
    g_assert_null(notification_topic(4, args));
    args[3] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    g_assert_cmpstr(notification_topic(4, args), ==, "containers");
    args[2] = "firewall";
    g_assert_cmpstr(notification_topic(4, args), ==, "firewall");
    args[2] = "usb";
    g_assert_null(notification_topic(4, args));
    select_page(app, "overview");
}

static void test_about_identity(void)
{
    GtkWidget *about = about_window(&test_app);
    g_assert_cmpstr(adw_about_window_get_application_name(ADW_ABOUT_WINDOW(about)), ==, "OctoShield");
    g_assert_cmpstr(adw_about_window_get_application_icon(ADW_ABOUT_WINDOW(about)), ==, "io.vdm.OctoShield");
    g_assert_cmpstr(adw_about_window_get_developer_name(ADW_ABOUT_WINDOW(about)), ==, "Vast Development Method");
    g_assert_cmpstr(adw_about_window_get_website(ADW_ABOUT_WINDOW(about)), ==, "https://www.vdm.io");
    g_assert_cmpstr(adw_about_window_get_support_url(ADW_ABOUT_WINDOW(about)), ==, "https://github.com/octoleo/octoshield/issues");
    g_assert_cmpint(adw_about_window_get_license_type(ADW_ABOUT_WINDOW(about)), ==, GTK_LICENSE_APACHE_2_0);
    g_assert_cmpstr(adw_about_window_get_version(ADW_ABOUT_WINDOW(about)), ==, OCTOSHIELD_VERSION);
    g_assert_nonnull(strstr(adw_about_window_get_comments(ADW_ABOUT_WINDOW(about)), "Octoleo"));
    g_assert_true(about_link(ADW_ABOUT_WINDOW(about), "octoshield:updates", &test_app));
    g_assert_true(gtk_widget_get_visible(GTK_WIDGET(test_app.updates_window)));
    g_assert_true(gtk_widget_is_ancestor(test_app.update_check, GTK_WIDGET(test_app.updates_window)));
    gtk_window_close(test_app.updates_window);
    select_page(&test_app, "overview");
}

static void test_page_screenshots(void)
{
    /* Capture the real initial pages before any fixture process runs. We do
     * not invent inspection output, a protected state, or a device inventory. */
    g_assert_null(test_app.operation);
    g_autofree gchar *initial_log = log_text();
    g_assert_cmpstr(initial_log, ==, "");
    g_assert_false(gtk_widget_get_visible(test_app.progress));
    g_assert_false(gtk_widget_get_visible(test_app.activity_button));
    static const char *const pages[] = {"overview", "protections", "usb", "office", "privacy", "diagnostics", "recovery"};
    static const AdwColorScheme schemes[] = {ADW_COLOR_SCHEME_FORCE_LIGHT, ADW_COLOR_SCHEME_FORCE_DARK};
    static const char *const labels[] = {"light", "dark"};
    if (g_getenv("OCTOSHIELD_TEST_SCREENSHOTS") != NULL)
        g_assert_cmpint(g_mkdir_with_parents("build/screenshots", 0755), ==, 0);
    for (gsize theme = 0; theme < G_N_ELEMENTS(schemes); theme++) {
        adw_style_manager_set_color_scheme(test_app.style_manager, schemes[theme]);
        for (gsize i = 0; i < G_N_ELEMENTS(pages); i++) {
            select_page(&test_app, pages[i]);
            g_assert_cmpstr(gtk_stack_get_visible_child_name(test_app.pages), ==, pages[i]);
            g_autofree gchar *path = g_strdup_printf("build/screenshots/OctoShield-%s-%s.png", pages[i], labels[theme]);
            save_widget_png(GTK_WIDGET(test_app.window), path);
        }
    }
    select_page(&test_app, "overview");
    adw_style_manager_set_color_scheme(test_app.style_manager, ADW_COLOR_SCHEME_DEFAULT);
}

static void test_icon_decoding(void)
{
    /* Theme lookup alone can succeed without an SVG loader, while GTK renders
     * a broken-image placeholder. Decode the actual backing file for every
     * symbolic icon the frontend uses, including the monitoring activity icon.
     * These names deliberately come from Adwaita, not optional application
     * packages such as GNOME System Monitor. */
    static const char *const names[] = {
        "dialog-information-symbolic", "dialog-password-symbolic",
        "dialog-question-symbolic", "dialog-warning-symbolic", "object-select-symbolic",
        "document-open-recent-symbolic", "drive-removable-media-symbolic",
        "edit-undo-symbolic", "help-browser-symbolic", "help-about-symbolic",
        "media-playback-stop-symbolic", "network-wireless-symbolic",
        "network-workgroup-symbolic", "network-transmit-receive-symbolic",
        "notifications-disabled-symbolic", "preferences-system-notifications-symbolic",
        "preferences-system-symbolic", "security-high-symbolic",
        "software-update-available-symbolic", "system-lock-screen-symbolic",
        "text-x-generic-symbolic", "view-grid-symbolic", "view-refresh-symbolic"
    };
    GtkIconTheme *theme = gtk_icon_theme_get_for_display(gtk_widget_get_display(GTK_WIDGET(test_app.window)));
    for (gsize i = 0; i < G_N_ELEMENTS(names); i++) {
        g_test_message("Decoding installed icon %s", names[i]);
        g_autoptr(GtkIconPaintable) icon = gtk_icon_theme_lookup_icon(theme, names[i], NULL,
                                                                   32, 1, GTK_TEXT_DIR_LTR,
                                                                   GTK_ICON_LOOKUP_FORCE_SYMBOLIC);
        g_assert_nonnull(icon);
        g_assert_cmpstr(gtk_icon_paintable_get_icon_name(icon), ==, names[i]);
        GFile *file = gtk_icon_paintable_get_file(icon);
        g_assert_nonnull(file);
        g_autoptr(GError) error = NULL;
        g_autoptr(GFileInputStream) input = g_file_read(file, NULL, &error);
        g_assert_no_error(error);
        g_assert_nonnull(input);
        g_autoptr(GdkPixbuf) pixbuf = gdk_pixbuf_new_from_stream_at_scale(G_INPUT_STREAM(input),
                                                                      32, 32, TRUE, NULL, &error);
        g_assert_no_error(error);
        g_assert_nonnull(pixbuf);
        g_assert_cmpint(gdk_pixbuf_get_width(pixbuf), >, 0);
        g_assert_cmpint(gdk_pixbuf_get_height(pixbuf), >, 0);
    }
}

static void test_success(void)
{
    launch_fixture("success");
    drain_operation(FALSE);
    g_autofree gchar *text = log_text();
    g_assert_nonnull(strstr(text, "fixture inspection output"));
    g_assert_nonnull(strstr(text, "fixture stderr diagnostic"));
    g_assert_nonnull(strstr(text, "Operation completed successfully."));
}

static void test_missing_done(void)
{
    launch_fixture("missing-done");
    drain_operation(FALSE);
    g_autofree gchar *text = log_text();
    g_assert_nonnull(strstr(text, "No valid completion result"));
    g_assert_null(strstr(text, "Operation completed successfully."));
}

static void test_exit_mismatch(void)
{
    launch_fixture("bad-exit");
    drain_operation(FALSE);
    g_autofree gchar *text = log_text();
    g_assert_nonnull(test_app.result_window);
    g_assert_nonnull(strstr(test_app.result_summary, "could not be verified"));
    g_assert_null(strstr(text, "Operation completed successfully."));
}

static void test_oversize(void)
{
    launch_fixture("oversize");
    drain_operation(FALSE);
    g_autofree gchar *text = log_text();
    g_assert_nonnull(strstr(text, "exceeded the allowed line length"));
    g_assert_null(strstr(text, "Operation completed successfully."));
    g_assert_cmpuint(strlen(text), <, 5000);
}

static void test_failure_change_state(void)
{
    const struct { const gchar *fixture; gboolean unchanged; } cases[] = {
        {"failure-before-change", TRUE},
        {"failure-after-change", FALSE},
        {"failure-unknown-state", FALSE},
        {"failure-invalid-state", FALSE},
        {"failure-invalid-after-done", FALSE}
    };
    for (guint i = 0; i < G_N_ELEMENTS(cases); i++) {
        g_test_message("Failure feedback for %s", cases[i].fixture);
        launch_fixture(cases[i].fixture);
        test_app.operation->changes = TRUE;
        drain_operation(FALSE);
        g_autofree gchar *text = log_text();
        g_assert_null(strstr(text, "Operation completed successfully."));
        if (cases[i].unchanged) {
            g_assert_null(strstr(test_app.result_summary, "Recovery"));
            g_assert_nonnull(strstr(text, "No protection changes were started."));
            g_assert_null(strstr(text, "Earlier confirmed changes may still be in effect"));
            g_assert_cmpstr(test_app.result_title, ==, "No changes applied");
        } else {
            g_assert_null(strstr(text, "No protection changes were started."));
            g_assert_nonnull(strstr(text, "Earlier confirmed changes may still be in effect"));
        }
    }
}

static void test_operation_outcomes(void)
{
    const struct { const gchar *fixture; const gchar *summary; } cases[] = {
        {"failure-declined", NULL},
        {"failure-local-declined", NULL},
        {"failure-lost-decline", "Unable to apply change"},
        {"failure-partial", "Operation incomplete"},
        {"failure-unverified", "Change unverified"},
        {"failure-no-change", "No changes applied"}
    };
    for (guint i = 0; i < G_N_ELEMENTS(cases); i++) {
        launch_fixture(cases[i].fixture);
        test_app.operation->changes = TRUE;
        drain_operation(FALSE);
        g_assert_cmpstr(test_app.result_title, ==, cases[i].summary);
        g_assert_cmpint(test_app.result_window != NULL, ==, cases[i].summary != NULL);
        g_autofree gchar *text = log_text();
        g_assert_null(strstr(text, "Operation completed successfully."));
    }
}

static void test_confirmations(void)
{
    launch_fixture("prompts");
    drain_operation(TRUE);
    g_autofree gchar *text = log_text();
    g_assert_nonnull(strstr(text, "Operation completed successfully."));
}


static JsonObject *usb_fixture(const char *token, const char *profile, const char *state)
{
    JsonObject *usb = json_object_new();
    json_object_set_boolean_member(usb, "available", TRUE);
    json_object_set_int_member(usb, "pending", g_str_equal(state, "blocked") ? 1 : 0);
    json_object_set_string_member(usb, "profile", profile);
    JsonArray *devices = json_array_new();
    JsonObject *device = json_object_new();
    json_object_set_int_member(device, "id", 42);
    json_object_set_string_member(device, "token", token);
    json_object_set_string_member(device, "profile", profile);
    json_object_set_string_member(device, "state", state);
    json_object_set_string_member(device, "name", "Travel USB key <untrusted name>");
    json_object_set_string_member(device, "vendor_product", "1234:5678");
    json_object_set_string_member(device, "port", "1-2");
    json_object_set_string_member(device, "category", "Storage");
    json_array_add_object_element(devices, device);
    json_object_set_array_member(usb, "devices", devices);
    return usb;
}

static void request_usb_prompt(const char *profile, const char *token)
{
    g_autofree gchar *path = NULL;
    int fd = g_file_open_tmp("octoshield-pending-XXXXXX", &path, NULL);
    g_assert_cmpint(fd, >=, 0);
    g_autofree gchar *batch = g_strdup_printf("[\"%s:%s\"]", profile, token);
    g_assert_cmpint(write(fd, batch, strlen(batch)), ==, (ssize_t)strlen(batch));
    close(fd);
    usb_requested_keys(&test_app, path);
    g_assert_cmpint(unlink(path), ==, 0);
}

static void test_usb_prompt_deduplication_and_cancel(void)
{
    g_autofree gchar *token = g_strnfill(64, 'a');
    g_autofree gchar *replacement = g_strnfill(64, 'b');
    g_autoptr(JsonObject) usb = usb_fixture(token, "office", "blocked");
    test_app.local_session_ready = TRUE;
    render_usb_status(&test_app, usb);
    g_assert_null(test_app.usb_prompt); /* No repeated decision after restarting the GUI. */
    test_app.local_session_ready = FALSE;
    request_usb_prompt("office", token);
    render_usb_status(&test_app, usb);
    g_assert_null(test_app.usb_prompt);
    test_app.local_session_ready = TRUE;
    Operation busy = {.app = &test_app};
    test_app.operation = &busy;
    render_usb_status(&test_app, usb);
    g_assert_null(test_app.usb_prompt);
    test_app.operation = NULL;
    render_usb_status(&test_app, usb);
    g_assert_nonnull(test_app.usb_prompt);
    g_assert_cmpstr(adw_message_dialog_get_response_label(test_app.usb_prompt, "profile"), ==, "Remember in Office");
    g_assert_cmpint(adw_message_dialog_get_response_appearance(test_app.usb_prompt, "block"), ==, ADW_RESPONSE_SUGGESTED);
    g_assert_cmpint(adw_message_dialog_get_response_appearance(test_app.usb_prompt, "once"), ==, ADW_RESPONSE_DEFAULT);
    g_assert_cmpstr(adw_message_dialog_get_default_response(test_app.usb_prompt), ==, "block");
    g_assert_cmpstr(adw_message_dialog_get_close_response(test_app.usb_prompt), ==, "block");
    g_assert_nonnull(strstr(adw_message_dialog_get_body(test_app.usb_prompt), "office"));
    gtk_window_close(GTK_WINDOW(test_app.usb_prompt));
    g_assert_null(test_app.operation);
    g_assert_null(test_app.pending_request);
    g_assert_null(test_app.session);
    render_usb_status(&test_app, usb);
    g_assert_null(test_app.usb_prompt);
    json_object_set_string_member(json_array_get_object_element(array_member(usb, "devices"), 0), "token", replacement);
    request_usb_prompt("office", replacement);
    render_usb_status(&test_app, usb);
    g_assert_nonnull(test_app.usb_prompt);
    /* Disconnecting revokes the visible decision without submitting approval. */
    render_usb_status(&test_app, NULL);
    g_assert_null(test_app.usb_prompt);
    g_assert_null(test_app.operation);
    g_assert_null(test_app.pending_request);
    test_app.local_session_ready = FALSE;
}

static void test_usb_approval_is_bound_before_authentication(void)
{
    g_autofree gchar *token = g_strnfill(64, 'c');
    g_autoptr(JsonObject) usb = usb_fixture(token, "conference", "blocked");
    request_usb_prompt("conference", token);
    test_app.local_session_ready = TRUE;
    render_usb_status(&test_app, usb);
    g_assert_nonnull(test_app.usb_prompt);
    /* An in-progress synthetic authentication holds the request without ever
     * spawning pkexec or accepting a system credential in this test. */
    Session session = {.app = &test_app};
    test_app.auth_required = TRUE;
    test_app.session = &session;
    answer_dialog(test_app.usb_prompt, "profile");
    g_assert_nonnull(test_app.pending_request);
    g_assert_cmpstr(test_app.pending_request->argv[2], ==, "usb");
    g_assert_cmpstr(test_app.pending_request->argv[3], ==, "approve");
    g_assert_cmpstr(test_app.pending_request->argv[4], ==, "42");
    g_assert_cmpstr(test_app.pending_request->argv[5], ==, token);
    g_assert_cmpstr(test_app.pending_request->argv[6], ==, "conference");
    g_assert_cmpstr(test_app.pending_request->argv[7], ==, "profile");
    g_assert_null(test_app.operation);
    request_free(test_app.pending_request); test_app.pending_request = NULL;
    test_app.session = NULL; test_app.auth_required = FALSE;
    test_app.local_session_ready = FALSE;
    render_usb_status(&test_app, NULL);
    update_actions(&test_app);
}

static void test_usb_profile_and_remembered_decisions(void)
{
    g_autofree gchar *token = g_strnfill(64, 'd');
    g_autoptr(JsonObject) usb = usb_fixture(token, "office", "blocked");
    JsonObject *device = json_array_get_object_element(array_member(usb, "devices"), 0);
    json_object_set_boolean_member(device, "remembered", TRUE);
    request_usb_prompt("office", token);
    json_object_set_string_member(device, "name", "");
    json_object_set_string_member(device, "label", "USB device");
    test_app.local_session_ready = TRUE;
    render_usb_status(&test_app, usb);
    g_assert_nonnull(test_app.usb_prompt);
    g_assert_nonnull(strstr(adw_message_dialog_get_body(test_app.usb_prompt), "USB device"));
    g_assert_cmpstr(adw_message_dialog_get_response_label(test_app.usb_prompt, "once"), ==, "Allow now");
    g_assert_false(adw_message_dialog_has_response(test_app.usb_prompt, "profile"));
    gtk_window_close(GTK_WINDOW(test_app.usb_prompt));
    json_object_set_string_member(usb, "profile", "home");
    json_object_set_string_member(device, "profile", "home");
    json_object_set_boolean_member(device, "remembered", FALSE);
    request_usb_prompt("home", token);
    render_usb_status(&test_app, usb);
    g_assert_nonnull(test_app.usb_prompt);
    g_assert_nonnull(strstr(adw_message_dialog_get_body(test_app.usb_prompt), "home"));
    /* A policy change closes this stale prompt and does not turn Cancel into
     * a block command against a device that is now allowed. */
    json_object_set_string_member(device, "state", "allowed");
    render_usb_status(&test_app, usb);
    g_assert_null(test_app.usb_prompt);
    UsbDevice *allowed = g_object_get_data(G_OBJECT(gtk_list_box_get_row_at_index(test_app.usb_devices, 0)), "usb-device");
    show_usb_prompt(allowed);
    g_assert_cmpstr(adw_message_dialog_get_heading(test_app.usb_prompt), ==, "Remember this USB device?");
    g_assert_cmpstr(adw_message_dialog_get_response_label(test_app.usb_prompt, "block"), ==, "Cancel");
    gtk_window_close(GTK_WINDOW(test_app.usb_prompt));
    g_assert_null(test_app.operation);
    render_usb_status(&test_app, NULL);
    test_app.local_session_ready = FALSE;
}

static void test_usb_setup_and_inventory(void)
{
    g_autofree gchar *token = g_strnfill(64, 'a');
    g_autoptr(JsonObject) usb = usb_fixture(token, "office", "allowed");
    const char *const actions[][2] = {{"setup", "Set up USB protection"}, {"resume", "Resume"}, {"start", "Start"},
                                      {"review", "Review changes"}, {"retry", "Retry"}};
    for (gsize i = 0; i < G_N_ELEMENTS(actions); i++) {
        json_object_set_string_member(usb, "action", actions[i][0]);
        render_usb_status(&test_app, usb);
        g_assert_true(gtk_widget_get_visible(GTK_WIDGET(test_app.usb_action)));
        g_assert_cmpstr(gtk_button_get_label(test_app.usb_action), ==, actions[i][1]);
        g_assert_cmpint(test_app.usb_activation, ==, i < 3);
    }
    json_object_set_string_member(usb, "action", "none");
    JsonObject *blocked = json_object_new();
    json_object_set_int_member(blocked, "id", 77);
    json_object_set_string_member(blocked, "state", "blocked");
    json_object_set_string_member(blocked, "name", "Test dock");
    json_object_set_string_member(blocked, "functions", "Input, Storage, Networking");
    json_object_set_string_member(blocked, "port", "3-4");
    json_object_set_string_member(blocked, "vendor_product", "1234:1234");
    json_array_add_object_element(array_member(usb, "devices"), blocked);
    json_object_set_int_member(usb, "pending", 1);
    render_usb_status(&test_app, usb);
    g_assert_false(gtk_widget_get_visible(GTK_WIDGET(test_app.usb_action)));
    AdwExpanderRow *first = ADW_EXPANDER_ROW(gtk_list_box_get_row_at_index(test_app.usb_devices, 0));
    g_assert_cmpstr(adw_preferences_row_get_title(ADW_PREFERENCES_ROW(first)), ==, "Test dock");
    const char *summary = adw_expander_row_get_subtitle(first);
    g_assert_nonnull(strstr(summary, "Input, Storage, Networking"));
    g_assert_nonnull(strstr(summary, "port 3-4"));
    g_assert_null(strstr(summary, "1234:1234"));
    g_assert_false(adw_expander_row_get_expanded(first));
    g_assert_true(widget_has_label_text(GTK_WIDGET(first), "ID 77 · 1234:1234"));
    json_object_set_boolean_member(usb, "available", FALSE);
    json_object_set_int_member(usb, "pending", 0);
    render_usb_status(&test_app, usb);
    g_assert_nonnull(strstr(gtk_label_get_text(test_app.usb_pending), "unavailable"));
    g_assert_null(gtk_list_box_get_row_at_index(test_app.usb_devices, 0));
    render_usb_status(&test_app, NULL);
}

static void test_usb_saved_unplugged(void)
{
    g_autofree gchar *token = g_strnfill(64, 'a');
    g_autoptr(JsonObject) usb = usb_fixture(token, "office", "allowed");
    render_usb_status(&test_app, usb);
    g_autofree gchar *saved = g_strdup_printf("{\"kind\":\"usb\",\"profile\":\"office\",\"saved\":[{\"label\":\"Fixture storage\","
        "\"connected\":false,\"port\":\"2-1\",\"functions\":\"Storage\",\"token\":\"%s\"}]}", token);
    Operation operation = {.app = &test_app, .title = "Check remembered USB devices", .inspection = USB_SAVED_INSPECTION};
    test_app.operation = &operation;
    handle_data_log(&test_app, saved);
    test_app.operation = NULL;
    g_assert_true(operation.data_seen);
    g_assert_nonnull(strstr(gtk_label_get_text(test_app.usb_saved_summary), "1 saved approval in office"));
    AdwExpanderRow *row = ADW_EXPANDER_ROW(gtk_list_box_get_row_at_index(test_app.usb_saved, 0));
    g_assert_nonnull(strstr(adw_expander_row_get_subtitle(row), "Unplugged"));
    g_assert_true(widget_has_label_text(GTK_WIDGET(row), "Forget…"));
    g_autoptr(JsonParser) parser = json_parser_new();
    g_assert_true(json_parser_load_from_data(parser, saved, -1, NULL));
    JsonObject *root = json_node_get_object(json_parser_get_root(parser));
    json_object_set_boolean_member(json_array_get_object_element(array_member(root, "saved"), 0), "connected", TRUE);
    g_assert_true(show_usb_saved(&test_app, root));
    g_assert_null(gtk_list_box_get_row_at_index(test_app.usb_saved, 0));
    json_object_set_boolean_member(json_array_get_object_element(array_member(root, "saved"), 0), "connected", FALSE);
    g_assert_true(show_usb_saved(&test_app, root));
    json_object_set_string_member(usb, "profile", "home");
    render_usb_status(&test_app, usb);
    g_assert_null(gtk_list_box_get_row_at_index(test_app.usb_saved, 0));
    operation.data_seen = FALSE;
    test_app.operation = &operation;
    handle_data_log(&test_app, saved);
    test_app.operation = NULL;
    g_assert_false(operation.data_seen);
    render_usb_status(&test_app, NULL);
}

static GVariant *login_fixture(gboolean active, gboolean remote, gboolean locked, const char *type, guint uid)
{
    GVariantBuilder builder;
    g_variant_builder_init(&builder, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&builder, "{sv}", "Active", g_variant_new_boolean(active));
    g_variant_builder_add(&builder, "{sv}", "Remote", g_variant_new_boolean(remote));
    g_variant_builder_add(&builder, "{sv}", "LockedHint", g_variant_new_boolean(locked));
    g_variant_builder_add(&builder, "{sv}", "Type", g_variant_new_string(type));
    g_variant_builder_add(&builder, "{sv}", "User", g_variant_new("(uo)", uid, "/org/freedesktop/login1/user/test"));
    return g_variant_ref_sink(g_variant_builder_end(&builder));
}

static void test_login_requires_local_unlocked_graphical_owner(void)
{
    g_autoptr(GVariant) eligible = login_fixture(TRUE, FALSE, FALSE, "wayland", getuid());
    g_autoptr(GVariant) locked = login_fixture(TRUE, FALSE, TRUE, "wayland", getuid());
    g_autoptr(GVariant) remote = login_fixture(TRUE, TRUE, FALSE, "x11", getuid());
    g_autoptr(GVariant) inactive = login_fixture(FALSE, FALSE, FALSE, "wayland", getuid());
    g_autoptr(GVariant) tty = login_fixture(TRUE, FALSE, FALSE, "tty", getuid());
    g_autoptr(GVariant) other = login_fixture(TRUE, FALSE, FALSE, "wayland", getuid() + 1);
    g_assert_true(login_properties_eligible(eligible));
    g_assert_false(login_properties_eligible(locked));
    g_assert_false(login_properties_eligible(remote));
    g_assert_false(login_properties_eligible(inactive));
    g_assert_false(login_properties_eligible(tty));
    g_assert_false(login_properties_eligible(other));
}

static void test_launch_unlock_once(void)
{
    /* Feed cached session properties to the real login handler. Smoke mode
     * prevents the test from ever invoking the system password dialog. */
    g_autoptr(GError) error = NULL;
    g_autoptr(GDBusConnection) bus = g_bus_get_sync(G_BUS_TYPE_SESSION, NULL, &error);
    g_assert_no_error(error);
    GDBusProxy *proxy = g_dbus_proxy_new_sync(bus, G_DBUS_PROXY_FLAGS_DO_NOT_LOAD_PROPERTIES,
        NULL, g_dbus_connection_get_unique_name(bus), "/test/session", "org.freedesktop.login1.Session", NULL, &error);
    g_assert_no_error(error);
    g_autoptr(GVariant) properties = login_fixture(TRUE, FALSE, FALSE, "wayland", getuid());
    GVariantIter iter;
    const char *key;
    GVariant *value;
    g_variant_iter_init(&iter, properties);
    while (g_variant_iter_loop(&iter, "{&sv}", &key, &value))
        g_dbus_proxy_set_cached_property(proxy, key, value);
    test_app.login_session = proxy;
    test_app.smoke_test = TRUE;
    test_app.local_session_ready = FALSE;
    test_app.unlock_on_launch = TRUE;
    login_changed(proxy, NULL, NULL, &test_app);
    g_assert_true(test_app.local_session_ready);
    g_assert_false(test_app.unlock_on_launch);
    g_dbus_proxy_set_cached_property(proxy, "LockedHint", g_variant_new_boolean(TRUE));
    login_changed(proxy, NULL, NULL, &test_app);
    g_assert_false(test_app.local_session_ready);
    g_assert_false(test_app.unlock_on_launch);
    test_app.smoke_test = FALSE;
    g_clear_object(&test_app.login_session);
    update_actions(&test_app);
}

static Session *open_test_session(const char *fixture_name)
{
    const char *const argv[] = {test_executable, "--fixture", fixture_name, NULL};
    g_autoptr(GError) error = NULL;
    Session *session = g_new0(Session, 1);
    session->app = &test_app;
    session->process = g_subprocess_newv(argv, G_SUBPROCESS_FLAGS_STDIN_PIPE | G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_SILENCE, &error);
    g_assert_no_error(error);
    session->input = g_subprocess_get_stdin_pipe(session->process);
    session->output = g_subprocess_get_stdout_pipe(session->process);
    session->line = g_byte_array_new();
    test_app.session = session; test_app.auth_required = TRUE;
    test_app.local_session_ready = TRUE;
    session_read_next(session);
    g_subprocess_wait_async(session->process, NULL, session_waited, session);
    gint64 deadline = g_get_monotonic_time() + 5 * G_TIME_SPAN_SECOND;
    while (!session->ready && g_get_monotonic_time() < deadline) { g_main_context_iteration(NULL, FALSE); g_usleep(1000); }
    g_assert_true(session->ready);
    return session;
}

static void close_test_session(void)
{
    session_revoke(&test_app, "Test lock");
    gint64 deadline = g_get_monotonic_time() + 5 * G_TIME_SPAN_SECOND;
    while (test_app.session != NULL && g_get_monotonic_time() < deadline) { g_main_context_iteration(NULL, FALSE); g_usleep(1000); }
    g_assert_null(test_app.session);
    g_assert_false(administrator_ready(&test_app));
    g_assert_cmpstr(gtk_stack_get_visible_child_name(test_app.access_pages), ==, "locked");
    g_assert_false(test_app.connections_loaded);
    g_assert_false(test_app.access_loaded);
    g_assert_cmpint(test_app.connections_checked_at, ==, 0);
    test_app.auth_required = FALSE;
    test_app.local_session_ready = FALSE;
    update_actions(&test_app);
}

static void test_session_reuses_authenticated_transport(void)
{
    Session *session = open_test_session("session");
    gint64 deadline;
    const char *const args[] = {"status"};
    start_action(&test_app, "Session operation one", NULL, TRUE, FALSE, 1, args);
    drain_operation(FALSE);
    g_assert_true(session->ready);
    g_assert_false(g_output_stream_is_closed(session->input));
    g_signal_emit_by_name(adw_action_row_get_activatable_widget(ADW_ACTION_ROW(test_app.repair_action)), "clicked");
    deadline = g_get_monotonic_time() + 5 * G_TIME_SPAN_SECOND;
    while (test_app.confirmation == NULL && g_get_monotonic_time() < deadline) { g_main_context_iteration(NULL, FALSE); g_usleep(1000); }
    g_assert_nonnull(test_app.confirmation);
    g_assert_true(test_app.session == session);
    g_assert_null(test_app.preview);
    GtkWidget *scroll = adw_message_dialog_get_extra_child(test_app.confirmation);
    GtkWidget *view = gtk_scrolled_window_get_child(GTK_SCROLLED_WINDOW(scroll));
    GtkTextBuffer *buffer = gtk_text_view_get_buffer(GTK_TEXT_VIEW(view));
    GtkTextIter review_start, review_end;
    gtk_text_buffer_get_bounds(buffer, &review_start, &review_end);
    g_autofree gchar *review = gtk_text_buffer_get_text(buffer, &review_start, &review_end, FALSE);
    g_assert_nonnull(strstr(review, "remove the retired /etc/sudoers.d/99-octoshield drop-in"));
    g_assert_nonnull(strstr(review, "Apply this exact repair?"));
    answer_dialog(test_app.confirmation, "accept");
    drain_operation(FALSE);
    g_autofree gchar *text = log_text();
    g_assert_nonnull(strstr(text, "same session operation 2"));
    g_assert_nonnull(strstr(text, "late diagnostic after done"));
    g_assert_nonnull(strstr(text, "Operation completed successfully."));
    g_assert_cmpuint(session->next_request, ==, 2);
    close_test_session();
}

static void test_access_recovery_uses_session_and_retains_failure(void)
{
    select_access_profile("office");
    access_cancel_edit(NULL, &test_app);
    gtk_drop_down_set_selected(test_app.access_preset, 2);
    gtk_drop_down_set_selected(test_app.access_scope, 1);
    gtk_editable_set_text(test_app.access_ports, "8080,8443");
    gtk_editable_set_text(test_app.access_source, "192.168.20.42");
    gtk_editable_set_text(test_app.access_interface, "wlp2s0");
    gtk_drop_down_set_selected(test_app.access_duration, 2);
    g_autoptr(JsonObject) initial = access_fixture("office", "incomplete", FALSE);
    g_assert_true(show_access(&test_app, initial));
    Session *session = open_test_session("access-session");
    gint64 deadline;
    GtkButton *buttons[] = {test_app.access_apply, test_app.access_apply, test_app.access_restore, test_app.access_reconcile, NULL};
    const char *reviews[] = {"access recover office", "access recover office", "access restore", "access reconcile office", "access revoke office"};
    for (guint i = 0; i < G_N_ELEMENTS(buttons); i++) {
        if (i == 3) {
            access_fixture_recovery(initial, "drift", FALSE);
            g_assert_true(show_access(&test_app, initial));
        }
        if (i == 4) {
            GtkWidget *saved = gtk_widget_get_first_child(GTK_WIDGET(test_app.access_saved));
            GtkWidget *live = gtk_widget_get_first_child(GTK_WIDGET(test_app.access_rules));
            g_signal_emit_by_name(row_button(saved, "Edit"), "clicked");
            gtk_editable_set_text(test_app.access_ports, "8080,8443");
            gtk_drop_down_set_selected(test_app.access_duration, 2);
            buttons[i] = row_button(live, "Stop sharing");
        }
        g_assert_true(gtk_widget_is_sensitive(GTK_WIDGET(buttons[i])));
        g_signal_emit_by_name(buttons[i], "clicked");
        deadline = g_get_monotonic_time() + 5 * G_TIME_SPAN_SECOND;
        while (test_app.confirmation == NULL && g_get_monotonic_time() < deadline) { g_main_context_iteration(NULL, FALSE); g_usleep(1000); }
        g_assert_nonnull(test_app.confirmation);
        g_assert_true(test_app.session == session);
        g_assert_null(test_app.preview);
        GtkWidget *scroll = adw_message_dialog_get_extra_child(test_app.confirmation);
        GtkTextBuffer *buffer = gtk_text_view_get_buffer(GTK_TEXT_VIEW(gtk_scrolled_window_get_child(GTK_SCROLLED_WINDOW(scroll))));
        GtkTextIter start, end;
        gtk_text_buffer_get_bounds(buffer, &start, &end);
        g_autofree gchar *review = gtk_text_buffer_get_text(buffer, &start, &end, FALSE);
        g_assert_nonnull(strstr(review, reviews[i]));
        answer_dialog(test_app.confirmation, "accept");
        deadline = g_get_monotonic_time() + 5 * G_TIME_SPAN_SECOND;
        guint64 expected = 2 * (i + 1);
        while ((session->next_request < expected || test_app.operation != NULL || test_app.private_refresh_idle != 0) && g_get_monotonic_time() < deadline) {
            g_main_context_iteration(NULL, FALSE); g_usleep(1000);
        }
        g_assert_null(test_app.operation);
        g_assert_cmpuint(session->next_request, ==, expected);
        g_assert_true(test_app.session == session);
        g_assert_true(session->ready);
        g_assert_true(test_app.access_loaded);
        g_assert_cmpstr(selected_profile(&test_app, test_app.access_profile), ==, "office");
        g_assert_cmpstr(gtk_editable_get_text(test_app.access_ports), ==, "8080,8443");
        g_assert_cmpstr(gtk_editable_get_text(test_app.access_source), ==, "192.168.20.42");
        g_assert_cmpuint(gtk_drop_down_get_selected(test_app.access_duration), ==, 2);
        g_assert_cmpint(test_app.result_window != NULL, ==, i == 0);
        g_autofree gchar *current_log = log_text();
        if (i == 0) g_assert_nonnull(strstr(current_log, "Retained fixture error"));
        else g_assert_null(strstr(current_log, "Retained fixture error"));
        g_assert_cmpint(gtk_widget_get_sensitive(GTK_WIDGET(test_app.access_submit)), ==, i == 1 || i == 2);
    }
    g_assert_cmpstr(test_app.access_edit_id, ==, "g123-456-789");
    g_assert_true(gtk_widget_get_visible(test_app.access_pending));
    g_assert_null(g_object_get_data(G_OBJECT(gtk_widget_get_first_child(GTK_WIDGET(test_app.access_rules))), "access-rule"));
    /* Finish GTK dialog and text-scrolling transitions before unmapping the
     * application immediately after these deliberately rapid fixture replies. */
    deadline = g_get_monotonic_time() + 250 * G_TIME_SPAN_MILLISECOND;
    while (g_get_monotonic_time() < deadline) { g_main_context_iteration(NULL, FALSE); g_usleep(1000); }
    close_test_session();
}

static void test_guided_access_and_connections(void)
{
    access_cancel_edit(NULL, &test_app);
    ready_access_fixture();
    g_autoptr(JsonParser) parser = json_parser_new();
    const char *data = "{\"kind\":\"connections\",\"connections\":["
        "{\"uuid\":\"11111111-1111-1111-1111-111111111111\",\"name\":\"Workshop Wi-Fi\",\"type\":\"wifi\",\"interface\":\"wlp2s0\",\"active\":true,\"lan_candidate\":true,\"subnets\":[\"192.168.20.0/24\"],\"autoconnect\":\"no\",\"mdns\":\"0\",\"llmnr\":\"0\",\"mac\":\"stable\",\"runtime\":{\"state\":\"pending\",\"summary\":\"Reconnect to apply the saved privacy settings.\"},\"source_files\":[\"/etc/NetworkManager/system-connections/workshop.nmconnection\"]},"
        "{\"uuid\":\"22222222-2222-2222-2222-222222222222\",\"name\":\"Docker bridge\",\"type\":\"bridge\",\"interface\":\"docker0\",\"active\":true,\"lan_candidate\":false,\"subnets\":[\"172.17.0.0/16\"]}]}";
    g_assert_true(json_parser_load_from_data(parser, data, -1, NULL));
    show_lan_options(&test_app, array_member(json_node_get_object(json_parser_get_root(parser)), "connections"));
    show_connections(&test_app, json_node_get_object(json_parser_get_root(parser)));
    g_assert_true(test_app.connections_loaded);
    g_assert_cmpuint(test_app.lan_options->len, ==, 1);
    g_assert_cmpstr(string_member(selected_connection(&test_app), "name", ""), ==, "Workshop Wi-Fi");
    g_assert_cmpuint(gtk_drop_down_get_selected(test_app.privacy_autoconnect), ==, 1);
    g_assert_cmpuint(gtk_drop_down_get_selected(test_app.privacy_discovery), ==, 1);
    g_assert_cmpuint(gtk_drop_down_get_selected(test_app.privacy_mac), ==, 0);
    g_assert_nonnull(strstr(gtk_label_get_text(test_app.privacy_source), "workshop.nmconnection"));
    gtk_drop_down_set_selected(test_app.access_preset, 0);
    gtk_drop_down_set_selected(test_app.access_scope, 0);
    gtk_drop_down_set_selected(test_app.access_duration, 1);
    g_autoptr(GError) error = NULL;
    g_auto(GStrv) args = access_arguments(&test_app, &error);
    g_assert_no_error(error); g_assert_nonnull(args);
    g_assert_cmpstr(args[1], ==, "allow");
    g_assert_cmpstr(args[3], ==, "80,443");
    g_assert_cmpstr(args[4], ==, "tcp");
    g_assert_cmpstr(args[5], ==, "192.168.20.0/24");
    g_assert_cmpstr(args[6], ==, "wlp2s0@11111111-1111-1111-1111-111111111111");
    g_assert_cmpstr(args[7], ==, "60+disconnect");
    g_auto(GStrv) checked = octoshield_action_argv(TRUE, g_strv_length(args), (const char *const *)args, &error);
    g_assert_no_error(error); g_assert_nonnull(checked);
    GtkWidget *disconnect = gtk_widget_get_ancestor(GTK_WIDGET(test_app.access_disconnect), ADW_TYPE_ACTION_ROW);
    g_assert_true(gtk_widget_get_visible(disconnect));
    gtk_check_button_set_active(test_app.access_disconnect, FALSE);
    g_auto(GStrv) ordinary = access_arguments(&test_app, &error);
    g_assert_no_error(error); g_assert_cmpstr(ordinary[7], ==, "60");
    gtk_check_button_set_active(test_app.access_disconnect, TRUE);
    gtk_drop_down_set_selected(test_app.access_duration, 3);
    g_assert_false(gtk_widget_get_visible(disconnect));
    g_auto(GStrv) permanent = access_arguments(&test_app, &error);
    g_assert_no_error(error); g_assert_cmpstr(permanent[7], ==, "0");
    gtk_drop_down_set_selected(test_app.access_duration, 1);
    gtk_drop_down_set_selected(test_app.access_scope, 2);
    g_assert_false(gtk_widget_get_visible(disconnect));
    g_auto(GStrv) unrestricted = access_arguments(&test_app, &error);
    g_assert_no_error(error); g_assert_cmpstr(unrestricted[7], ==, "60");
    gtk_drop_down_set_selected(test_app.access_scope, 0);
    g_assert_true(gtk_widget_get_visible(disconnect));
    g_assert_false(gtk_widget_get_visible(test_app.access_custom));
    g_assert_true(json_parser_load_from_data(parser, "{\"kind\":\"connections\",\"connections\":[]}", -1, NULL));
    g_assert_true(show_connections(&test_app, json_node_get_object(json_parser_get_root(parser))));
    /* An empty page of saved connections cannot withdraw an active LAN. */
    g_assert_cmpuint(test_app.lan_options->len, ==, 1);
    show_lan_options(&test_app, NULL);
    g_assert_cmpuint(test_app.lan_options->len, ==, 0);
    g_auto(GStrv) missing = access_arguments(&test_app, &error);
    g_assert_null(missing); g_assert_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT); g_clear_error(&error);
    g_assert_true(json_parser_load_from_data(parser, data, -1, NULL));
    g_assert_true(show_connections(&test_app, json_node_get_object(json_parser_get_root(parser))));
    show_lan_options(&test_app, array_member(json_node_get_object(json_parser_get_root(parser)), "connections"));
    test_app.access_loaded = FALSE;
    g_auto(GStrv) stale = access_arguments(&test_app, &error);
    g_assert_null(stale); g_assert_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT); g_clear_error(&error);
    test_app.access_loaded = TRUE;
    update_actions(&test_app);
    g_assert_true(gtk_widget_get_sensitive(GTK_WIDGET(test_app.access_submit)));
    select_page(&test_app, "office");
    GtkWidget *empty = gtk_widget_get_first_child(GTK_WIDGET(test_app.access_rules));
    g_assert_nonnull(strstr(adw_action_row_get_subtitle(ADW_ACTION_ROW(empty)), "Add firewall rule"));
    test_app.review_focus = "firewall";
    focus_reviewed_row(&test_app);
    g_assert_true(gtk_window_get_focus(test_app.window) == GTK_WIDGET(test_app.access_toggle));
    g_assert_cmpstr(gtk_button_get_label(GTK_BUTTON(test_app.access_toggle)), ==, "Add firewall rule…");
    g_signal_emit_by_name(test_app.access_toggle, "clicked");
    g_assert_true(gtk_toggle_button_get_active(test_app.access_toggle));
    g_assert_cmpstr(gtk_button_get_label(test_app.access_submit), ==, "Review rule…");
    g_assert_null(test_app.operation);
    gtk_toggle_button_set_active(test_app.access_toggle, FALSE);
    select_page(&test_app, "privacy");
}

static void test_ambiguous_network_and_privacy(void)
{
    ready_access_fixture();
    g_clear_pointer(&test_app.lan_options, g_ptr_array_unref);
    g_clear_pointer(&test_app.access_network_identity, g_free);
    g_autoptr(JsonParser) parser = json_parser_new();
    const char *data = "{\"kind\":\"connections\",\"connections\":["
        "{\"uuid\":\"11111111-1111-1111-1111-111111111111\",\"name\":\"Workshop Wi-Fi\",\"type\":\"wifi\",\"interface\":\"wlp2s0\",\"active\":true,\"lan_candidate\":true,\"subnets\":[\"192.168.20.0/24\"],\"autoconnect\":\"unknown\",\"mdns\":\"0\",\"llmnr\":\"2\",\"mac\":\"random\"},"
        "{\"uuid\":\"33333333-3333-3333-3333-333333333333\",\"name\":\"Ethernet\",\"type\":\"ethernet\",\"interface\":\"enp1s0\",\"active\":true,\"lan_candidate\":true,\"subnets\":[\"192.168.30.0/24\"]}]}";
    g_assert_true(json_parser_load_from_data(parser, data, -1, NULL));
    show_lan_options(&test_app, array_member(json_node_get_object(json_parser_get_root(parser)), "connections"));
    g_assert_true(show_connections(&test_app, json_node_get_object(json_parser_get_root(parser))));
    g_assert_cmpuint(test_app.lan_options->len, ==, 2);
    /* Use a real placeholder: some GTK versions retain an existing choice
     * when asked for GTK_INVALID_LIST_POSITION. */
    g_assert_cmpuint(gtk_drop_down_get_selected(test_app.access_network), ==, 2);
    g_autoptr(GError) error = NULL;
    g_auto(GStrv) ambiguous = access_arguments(&test_app, &error);
    g_assert_null(ambiguous); g_assert_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT); g_clear_error(&error);
    gtk_drop_down_set_selected(test_app.access_network, 1);
    g_auto(GStrv) chosen = access_arguments(&test_app, &error);
    g_assert_no_error(error); g_assert_nonnull(chosen);
    g_assert_cmpstr(chosen[5], ==, "192.168.30.0/24");
    g_assert_cmpstr(chosen[6], ==, "enp1s0@33333333-3333-3333-3333-333333333333");
    g_assert_true(show_connections(&test_app, json_node_get_object(json_parser_get_root(parser))));
    g_assert_cmpuint(gtk_drop_down_get_selected(test_app.access_network), ==, 1);
    g_auto(GStrv) preserved = access_arguments(&test_app, &error);
    g_assert_no_error(error); g_assert_nonnull(preserved);
    g_assert_cmpstr(preserved[5], ==, "192.168.30.0/24");
    JsonArray *connections = array_member(json_node_get_object(json_parser_get_root(parser)), "connections");
    JsonNode *first = json_node_copy(json_array_get_element(connections, 0));
    json_array_remove_element(connections, 0);
    json_array_add_element(connections, first);
    show_lan_options(&test_app, array_member(json_node_get_object(json_parser_get_root(parser)), "connections"));
    g_assert_true(show_connections(&test_app, json_node_get_object(json_parser_get_root(parser))));
    g_assert_cmpuint(gtk_drop_down_get_selected(test_app.access_network), ==, 0);
    g_auto(GStrv) reordered = access_arguments(&test_app, &error);
    g_assert_no_error(error); g_assert_nonnull(reordered);
    g_assert_cmpstr(reordered[5], ==, "192.168.30.0/24");
    g_assert_cmpstr(reordered[6], ==, "enp1s0@33333333-3333-3333-3333-333333333333");
    g_assert_cmpuint(gtk_drop_down_get_selected(test_app.privacy_autoconnect), ==, 2);
    g_assert_cmpuint(gtk_drop_down_get_selected(test_app.privacy_discovery), ==, 2);
    g_assert_cmpuint(gtk_drop_down_get_selected(test_app.privacy_mac), ==, 2);
    GtkWidget *save = gtk_button_new();
    g_object_ref_sink(save);
    g_object_set_data(G_OBJECT(save), "privacy-key", "discovery");
    privacy_save_clicked(GTK_BUTTON(save), &test_app);
    g_assert_null(test_app.operation); g_assert_null(test_app.preview);
    GListModel *windows = gtk_window_get_toplevels();
    gboolean refused = FALSE;
    for (guint i = 0; i < g_list_model_get_n_items(windows); i++) {
        g_autoptr(GtkWindow) window = g_list_model_get_item(windows, i);
        if (ADW_IS_MESSAGE_DIALOG(window) && g_strcmp0(adw_message_dialog_get_heading(ADW_MESSAGE_DIALOG(window)), "Choose a connection and setting") == 0) {
            refused = TRUE;
            gtk_window_destroy(window);
            break;
        }
    }
    g_assert_true(refused);
    g_object_unref(save);
    /* A new connection can reuse the exact same subnet and interface. */
    json_object_set_string_member(json_array_get_object_element(connections, 0), "uuid", "44444444-4444-4444-4444-444444444444");
    show_lan_options(&test_app, connections);
    g_assert_cmpuint(gtk_drop_down_get_selected(test_app.access_network), ==, 2);
    g_auto(GStrv) replaced = access_arguments(&test_app, &error);
    g_assert_null(replaced); g_assert_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT); g_clear_error(&error);
    /* A disappearing selection must not silently become another single LAN
     * on either the first inspection or a later refresh. */
    json_array_remove_element(connections, 0);
    for (guint i = 0; i < 2; i++) {
        show_lan_options(&test_app, connections);
        g_assert_cmpuint(test_app.lan_options->len, ==, 1);
        g_assert_cmpuint(gtk_drop_down_get_selected(test_app.access_network), ==, 1);
        g_auto(GStrv) disappeared = access_arguments(&test_app, &error);
        g_assert_null(disappeared); g_assert_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT); g_clear_error(&error);
    }
}

static void test_network_review_groups(void)
{
    select_access_profile("home");
    g_autoptr(JsonObject) root = access_fixture("home", "ready", TRUE);
    const char *ids[] = {"g1-2-3", "g1-2-4", "g1-2-5"};
    for (guint i = 0; i < G_N_ELEMENTS(ids); i++) {
        JsonObject *rule = json_object_new();
        json_object_set_string_member(rule, "id", ids[i]);
        json_object_set_string_member(rule, "label", "Incoming access");
        json_object_set_string_member(rule, "ports", i == 0 ? "22" : i == 1 ? "80,443" : "8080");
        json_object_set_string_member(rule, "protocol", "tcp");
        json_object_set_string_member(rule, "source", "192.0.2.0/24");
        json_object_set_string_member(rule, "interface", i == 0 ? "eth0" : "wlan0");
        json_object_set_int_member(rule, "expires_at", 0);
        json_object_set_string_member(rule, "state", "active");
        json_array_add_object_element(array_member(root, "rules"), rule);
    }
    g_assert_true(show_access(&test_app, root));
    g_autofree gchar *one = g_compute_checksum_for_string(G_CHECKSUM_SHA256, ids[1], -1);
    g_autofree gchar *two = g_compute_checksum_for_string(G_CHECKSUM_SHA256, ids[2], -1);
    g_autofree gchar *keys = g_strjoin(",", two, one, NULL);
    char *args[] = {"octoshield-gtk", "--review", "firewall", keys, NULL};
    g_assert_cmpstr(notification_topic(4, args), ==, "firewall");
    test_app.alert_targets = g_strsplit(keys, ",", -1);
    g_assert_true(affected_permissions(&test_app) == GTK_WIDGET(gtk_list_box_get_row_at_index(test_app.access_rules, 1)));
    g_assert_null(test_app.alert_targets);
    for (guint i = 0; i < G_N_ELEMENTS(ids); i++) {
        GtkListBoxRow *row = gtk_list_box_get_row_at_index(test_app.access_rules, i);
        g_assert_cmpint(widget_has_label_text(GTK_WIDGET(row), "Network changed · Incoming access"), ==, i > 0);
    }
    args[2] = "containers";
    g_assert_null(notification_topic(4, args));
    args[2] = "firewall";
    keys[65] = ',';
    g_assert_null(notification_topic(4, args));
}

static void test_access_rows_and_edit(void)
{
    select_access_profile("home");
    g_autoptr(JsonParser) parser = json_parser_new();
    const char *data = "{\"kind\":\"access\",\"profile\":\"home\",\"managed\":true,\"summary\":\"Verified host firewall permissions.\",\"rules\":[{\"id\":\"g123-456-789\",\"label\":\"Web server\",\"ports\":\"80,443\",\"protocol\":\"tcp\",\"source\":\"192.168.20.0/24\",\"interface\":\"wlp2s0\",\"expires_at\":0,\"state\":\"active\"}]}";
    g_assert_true(json_parser_load_from_data(parser, data, -1, NULL));
    access_fixture_recovery(json_node_get_object(json_parser_get_root(parser)), "ready", TRUE);
    g_assert_true(show_access(&test_app, json_node_get_object(json_parser_get_root(parser))));
    GtkWidget *row = gtk_widget_get_first_child(GTK_WIDGET(test_app.access_rules));
    g_assert_true(ADW_IS_ACTION_ROW(row));
    g_assert_cmpstr(adw_preferences_row_get_title(ADW_PREFERENCES_ROW(row)), ==, "Web server");
    g_assert_nonnull(strstr(adw_action_row_get_subtitle(ADW_ACTION_ROW(row)), "Active · 80,443/tcp"));
    g_assert_true(widget_has_label_text(row, "Edit"));
    g_assert_true(widget_has_label_text(row, "Stop sharing"));
    g_assert_nonnull(strstr(adw_action_row_get_subtitle(ADW_ACTION_ROW(row)), "Profile home · Until revoked"));
    g_assert_false(gtk_widget_get_visible(test_app.access_recovery));
    g_assert_false(gtk_widget_get_visible(test_app.access_pending));
    g_assert_false(gtk_toggle_button_get_active(test_app.access_toggle));
    g_assert_true(g_str_has_prefix(gtk_label_get_text(test_app.access_stamp), "Checked "));
    test_app.access_observed_at -= 31;
    access_refresh_stamp(&test_app);
    g_assert_true(g_str_has_prefix(gtk_label_get_text(test_app.access_stamp), "Stale · Last checked "));
    JsonObject *rule = g_object_get_data(G_OBJECT(row), "access-rule");
    gtk_drop_down_set_selected(test_app.access_duration, 1);
    g_signal_emit_by_name(row_button(row, "Edit"), "clicked");
    g_assert_true(gtk_toggle_button_get_active(test_app.access_toggle));
    g_assert_cmpstr(gtk_button_get_label(test_app.access_submit), ==, "Save changes…");
    g_assert_cmpstr(test_app.access_edit_id, ==, "g123-456-789");
    g_assert_true(gtk_widget_get_visible(test_app.access_custom));
    g_assert_true(gtk_widget_get_visible(test_app.access_address));
    g_autoptr(GError) error = NULL;
    g_auto(GStrv) args = access_arguments(&test_app, &error);
    g_assert_no_error(error); g_assert_cmpstr(args[1], ==, "update");
    g_assert_cmpstr(args[3], ==, "g123-456-789"); g_assert_cmpstr(args[4], ==, "80,443");
    g_assert_cmpstr(args[8], ==, "0");
    json_object_set_int_member(rule, "expires_at", g_get_real_time() / G_USEC_PER_SEC + 3599);
    json_object_set_boolean_member(rule, "stop_on_disconnect", TRUE);
    g_signal_emit_by_name(row_button(row, "Edit"), "clicked");
    g_assert_nonnull(strstr(gtk_label_get_text(test_app.access_editing), "Keep expiry retains disconnect cleanup"));
    g_auto(GStrv) timed = access_arguments(&test_app, &error);
    g_assert_no_error(error);
    g_assert_cmpstr(timed[8], ==, "keep");
    gtk_editable_set_text(test_app.access_source, "any");
    gtk_editable_set_text(test_app.access_interface, "any");
    g_auto(GStrv) broad = access_arguments(&test_app, &error);
    g_assert_null(broad); g_assert_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT); g_clear_error(&error);
    gtk_drop_down_set_selected(test_app.access_scope, 2);
    gtk_drop_down_set_selected(test_app.access_duration, 3);
    g_auto(GStrv) explicit = access_arguments(&test_app, &error);
    g_assert_no_error(error);
    g_assert_cmpstr(explicit[6], ==, "any");
    g_assert_cmpstr(explicit[7], ==, "any");
    g_assert_cmpstr(explicit[8], ==, "0");
    access_cancel_edit(NULL, &test_app);
    g_assert_null(test_app.access_edit_id);
    g_assert_cmpstr(gtk_editable_get_text(test_app.access_ports), ==, "");
    g_assert_cmpstr(gtk_editable_get_text(test_app.access_source), ==, "");
    g_assert_cmpstr(gtk_editable_get_text(test_app.access_interface), ==, "");
    g_assert_cmpuint(gtk_drop_down_get_selected(test_app.access_preset), ==, 0);
    g_assert_cmpuint(gtk_drop_down_get_selected(test_app.access_scope), ==, 0);
    g_assert_cmpuint(gtk_drop_down_get_selected(test_app.access_duration), ==, 1);
    g_assert_false(gtk_toggle_button_get_active(test_app.access_toggle));
    g_assert_true(gtk_widget_get_first_child(GTK_WIDGET(test_app.access_rules)) == row);
    JsonObject *root = json_node_get_object(json_parser_get_root(parser));
    access_fixture_recovery(root, "pending", FALSE);
    json_object_set_string_member(object_member(root, "recovery"), "last_result", "applied");
    /* A saved edit can precede the independently observed active rule. */
    JsonArray *rules = json_array_new();
    JsonObject *pending = json_object_new();
    json_object_set_string_member(pending, "id", "g123-456-789");
    json_object_set_string_member(pending, "ports", "8080");
    json_object_set_string_member(pending, "protocol", "tcp");
    json_object_set_string_member(pending, "source", "192.168.20.0/24");
    json_object_set_string_member(pending, "interface", "wlp2s0");
    json_object_set_int_member(pending, "expires_at", 0);
    json_object_set_string_member(pending, "state", "pending");
    json_array_add_object_element(rules, pending);
    json_array_add_object_element(rules, json_object_ref(rule));
    json_object_set_array_member(root, "rules", rules);
    g_assert_true(show_access(&test_app, root));
    g_assert_true(gtk_widget_get_visible(test_app.access_recovery));
    g_assert_true(gtk_widget_get_visible(test_app.access_pending));
    GtkWidget *draft = gtk_widget_get_first_child(GTK_WIDGET(test_app.access_saved));
    g_assert_nonnull(strstr(adw_action_row_get_subtitle(ADW_ACTION_ROW(draft)), "8080/tcp"));
    g_assert_false(widget_has_label_text(draft, "Stop sharing"));
    row = gtk_widget_get_first_child(GTK_WIDGET(test_app.access_rules));
    g_assert_true(gtk_widget_get_sensitive(GTK_WIDGET(row_button(row, "Stop sharing"))));
    g_assert_nonnull(strstr(adw_action_row_get_subtitle(ADW_ACTION_ROW(row)), "Stop on disconnect"));
    g_assert_false(gtk_widget_get_sensitive(GTK_WIDGET(test_app.access_submit)));
    json_object_set_string_member(root, "profile", "missing-custom-profile");
    access_fixture_recovery(root, "ready", TRUE);
    g_assert_false(show_access(&test_app, root));
    g_assert_false(test_app.access_loaded);
    g_assert_null(gtk_widget_get_first_child(GTK_WIDGET(test_app.access_rules)));
    g_assert_null(gtk_widget_get_first_child(GTK_WIDGET(test_app.access_saved)));
    g_assert_nonnull(strstr(gtk_label_get_text(test_app.access_summary), "missing from the current profile list"));
    g_auto(GStrv) unknown = access_arguments(&test_app, &error);
    g_assert_null(unknown); g_assert_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT); g_clear_error(&error);
    json_object_set_string_member(root, "profile", "home");
    access_fixture_recovery(root, "ready", TRUE);
    g_assert_true(show_access(&test_app, root));
    gtk_drop_down_set_selected(test_app.access_scope, 2);
    g_auto(GStrv) refreshed = access_arguments(&test_app, &error);
    g_assert_no_error(error); g_assert_nonnull(refreshed);
    g_assert_cmpstr(refreshed[1], ==, "allow");
    g_assert_cmpstr(refreshed[2], ==, "home");
}

static GtkExpander *first_details_expander(GtkWidget *widget)
{
    if (GTK_IS_EXPANDER(widget)) return GTK_EXPANDER(widget);
    for (GtkWidget *child = gtk_widget_get_first_child(widget); child; child = gtk_widget_get_next_sibling(child)) {
        GtkExpander *expander = first_details_expander(child);
        if (expander) return expander;
    }
    return NULL;
}

static void test_diagnostics_paging_and_plan(void)
{
    g_autoptr(JsonParser) parser = json_parser_new();
    const char *details = "{\"kind\":\"diagnostics\",\"topic\":\"containers\",\"title\":\"Docker ports\",\"summary\":\"Shared services.\","
        "\"offset\":0,\"next_offset\":1,\"total\":21,\"truncated\":true,\"findings\":[{\"title\":\"demo / web\",\"state\":\"partial\","
        "\"detail\":\"Published on [::]:8443\",\"action\":\"Check the Compose service.\"}]}";
    g_assert_true(json_parser_load_from_data(parser, details, -1, NULL));
    JsonObject *data = json_node_get_object(json_parser_get_root(parser));
    g_assert_true(show_diagnostics(&test_app, data));
    GtkWidget *list = GTK_WIDGET(test_app.diagnostics_findings);
    g_assert_true(widget_has_label_text(list, "Next findings"));
    g_assert_nonnull(strstr(gtk_label_get_text(test_app.diagnostics_summary), "of 21 findings"));
    g_assert_true(widget_has_label_text(list, "Published on [::]:8443"));
    json_object_set_int_member(data, "next_offset", 0);
    g_assert_false(show_diagnostics(&test_app, data));
    const char *plan = "{\"kind\":\"container-plan\",\"id\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
        "\"token\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\","
        "\"current\":[\"[::]:8443 → 443/tcp\"],\"proposed\":[\"[::1]:8443 → 443/tcp\"],"
        "\"snapshot_path\":\"/synthetic/web.reviewed.json\",\"warning\":\"Keep Applied configuration private.\"}";
    g_assert_true(json_parser_load_from_data(parser, plan, -1, NULL));
    data = json_node_get_object(json_parser_get_root(parser));
    g_assert_true(show_container_plan(&test_app, data));
    g_assert_true(widget_has_label_text(list, "[::]:8443 → 443/tcp"));
    g_assert_true(widget_has_label_text(list, "[::1]:8443 → 443/tcp"));
    GtkExpander *expander = first_details_expander(list);
    g_assert_nonnull(expander);
    g_assert_false(gtk_expander_get_expanded(expander));
    gtk_expander_set_expanded(expander, TRUE);
    g_assert_true(widget_has_label_text(list, "Applied configuration"));
    json_object_remove_member(data, "current");
    g_assert_false(show_container_plan(&test_app, data));
    clear_list(test_app.diagnostics_findings);
    g_clear_pointer(&test_app.container_plan, json_object_unref);
    test_app.container_apply = NULL;
}

static void test_independent_encryption_and_details(void)
{
    g_autoptr(JsonParser) parser = json_parser_new();
    g_assert_true(json_parser_load_from_data(parser, "{\"profiles\":{\"available\":false},\"exposures\":{\"disk_encryption\":{\"state\":\"active\",\"summary\":\"Encryption backs the root filesystem.\"}}}", -1, NULL));
    JsonObject *root = json_node_get_object(json_parser_get_root(parser));
    StatusRow *disk = NULL;
    for (guint i = 0; i < test_app.status_rows->len; i++) {
        StatusRow *row = g_ptr_array_index(test_app.status_rows, i);
        if (g_str_equal(row->key, "disk_encryption")) disk = row;
    }
    g_assert_nonnull(disk); update_status_row(disk, root, NULL);
    g_assert_cmpstr(gtk_label_get_text(disk->badge), ==, "Encryption detected");
    g_assert_true(widget_has_label_text(GTK_WIDGET(disk->row), "Review"));
    const char *details = "{\"kind\":\"diagnostics\",\"topic\":\"disk_encryption\",\"title\":\"Storage encryption\",\"summary\":\"Root encryption verified; separate volumes listed below.\",\"findings\":[{\"title\":\"System filesystem\",\"state\":\"active\",\"detail\":\"Encrypted mapper backs this mount.\",\"source\":\"/dev/mapper/system-root\",\"action\":\"No change is required for this filesystem.\"}]}";
    g_assert_true(json_parser_load_from_data(parser, details, -1, NULL));
    show_diagnostics(&test_app, json_node_get_object(json_parser_get_root(parser)));
    g_assert_cmpstr(gtk_label_get_text(test_app.diagnostics_title), ==, "Storage encryption");
    GtkWidget *list = GTK_WIDGET(test_app.diagnostics_findings);
    g_assert_true(adw_expander_row_get_expanded(ADW_EXPANDER_ROW(gtk_widget_get_first_child(list))));
    g_assert_true(widget_has_label_text(list, "What was found"));
    g_assert_true(widget_has_label_text(list, "Next step"));
    GtkExpander *source = first_details_expander(list);
    g_assert_nonnull(source);
    g_assert_false(gtk_expander_get_expanded(source));
    gtk_expander_set_expanded(source, TRUE);
    g_assert_true(widget_has_label_text(list, "/dev/mapper/system-root"));
    gtk_expander_set_expanded(source, FALSE);
    g_assert_true(widget_has_label_text(GTK_WIDGET(test_app.diagnostics_findings), "No change is required for this filesystem."));
    update_actions(&test_app);
    select_page(&test_app, "diagnostics");
}

static void test_access_recovery_readiness_and_draft(void)
{
    select_access_profile("office");
    access_cancel_edit(NULL, &test_app);
    g_autoptr(JsonObject) root = access_fixture("office", "incomplete", FALSE);
    JsonObject *rule = json_object_new();
    json_object_set_string_member(rule, "id", "g123-456-789");
    json_object_set_string_member(rule, "label", "Fixture web server");
    json_object_set_string_member(rule, "ports", "80,443");
    json_object_set_string_member(rule, "protocol", "tcp");
    json_object_set_string_member(rule, "source", "192.168.20.0/24");
    json_object_set_string_member(rule, "interface", "wlp2s0");
    json_object_set_string_member(rule, "state", "failed");
    json_object_set_int_member(rule, "expires_at", 0);
    json_array_add_object_element(array_member(root, "rules"), rule);
    g_assert_true(show_access(&test_app, root));
    g_assert_nonnull(strstr(gtk_label_get_text(test_app.access_recovery_detail), "nftables reload was refused"));
    g_assert_nonnull(strstr(gtk_label_get_text(test_app.access_recovery_detail), "Recorded assignment: office"));
    g_assert_false(gtk_widget_get_sensitive(GTK_WIDGET(test_app.access_submit)));
    g_assert_true(gtk_widget_get_sensitive(GTK_WIDGET(test_app.access_apply)));
    g_assert_true(gtk_widget_get_sensitive(GTK_WIDGET(test_app.access_restore)));
    g_assert_true(gtk_widget_get_visible(GTK_WIDGET(test_app.access_last_change)));
    g_assert_true(gtk_widget_get_visible(test_app.access_pending));
    GtkWidget *row = gtk_widget_get_first_child(GTK_WIDGET(test_app.access_saved));
    g_assert_false(widget_has_label_text(row, "Stop sharing"));
    /* A draft is never revocable, even with a direct callback. */
    access_revoke_clicked(row_button(row, "Edit"), &test_app);
    g_assert_null(test_app.operation);
    g_signal_emit_by_name(row_button(row, "Edit"), "clicked");
    g_assert_true(gtk_widget_get_sensitive(GTK_WIDGET(test_app.access_ports)));
    gtk_editable_set_text(test_app.access_ports, "8080,8443");
    gtk_editable_set_text(test_app.access_source, "192.168.20.42");
    gtk_drop_down_set_selected(test_app.access_duration, 2);
    g_autoptr(GError) error = NULL;
    g_auto(GStrv) blocked = access_arguments(&test_app, &error);
    g_assert_null(blocked); g_assert_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT); g_clear_error(&error);
    select_page(&test_app, "office");

    access_fixture_recovery(root, "ready", TRUE);
    g_assert_true(show_access(&test_app, root));
    g_assert_true(gtk_widget_get_sensitive(GTK_WIDGET(test_app.access_submit)));
    g_assert_cmpstr(test_app.access_edit_id, ==, "g123-456-789");
    g_assert_cmpstr(gtk_editable_get_text(test_app.access_ports), ==, "8080,8443");
    g_assert_cmpstr(gtk_editable_get_text(test_app.access_source), ==, "192.168.20.42");
    g_assert_cmpuint(gtk_drop_down_get_selected(test_app.access_duration), ==, 2);
    g_auto(GStrv) resumed = access_arguments(&test_app, &error);
    g_assert_no_error(error); g_assert_nonnull(resumed);
    g_assert_cmpstr(resumed[1], ==, "update");
    g_assert_cmpstr(resumed[2], ==, "office");
    g_assert_cmpstr(resumed[4], ==, "8080,8443");
    g_assert_null(test_app.operation);

    access_fixture_recovery(root, "drift", FALSE);
    g_assert_true(show_access(&test_app, root));
    g_assert_false(gtk_widget_get_sensitive(GTK_WIDGET(test_app.access_submit)));
    g_assert_false(gtk_widget_get_sensitive(GTK_WIDGET(test_app.access_apply)));
    g_assert_false(gtk_widget_get_sensitive(GTK_WIDGET(test_app.access_restore)));
    g_assert_true(gtk_widget_get_sensitive(GTK_WIDGET(test_app.access_reconcile)));
    json_object_set_boolean_member(root, "ready", TRUE);
    g_assert_false(show_access(&test_app, root));
    for (guint i = 0; i < 9; i++) {
        access_fixture_recovery(root, "ready", TRUE);
        JsonObject *recovery = object_member(root, "recovery");
        if (i == 0) json_object_set_string_member(root, "ready", "true");
        if (i == 1) json_object_set_string_member(recovery, "can_apply", "true");
        if (i == 2) json_object_set_string_member(recovery, "transaction", "../../etc/shadow");
        if (i == 3) json_object_set_string_member(object_member(recovery, "observed"), "state", "complete");
        if (i == 4) json_object_remove_member(root, "recovery");
        if (i == 5) json_object_set_string_member(object_member(recovery, "observed"), "state", "unknown");
        if (i == 6) json_object_remove_member(root, "checked_at");
        if (i == 7) json_object_set_int_member(root, "checked_at", g_get_real_time() / G_USEC_PER_SEC + 600);
        if (i == 8) json_object_set_string_member(rule, "expires_at", "unexpected text");
        g_assert_false(show_access(&test_app, root));
        g_assert_false(gtk_widget_get_sensitive(GTK_WIDGET(test_app.access_submit)));
        g_assert_false(gtk_widget_get_sensitive(GTK_WIDGET(test_app.access_apply)));
        g_assert_false(gtk_widget_get_sensitive(GTK_WIDGET(test_app.access_restore)));
        g_assert_false(gtk_widget_get_sensitive(GTK_WIDGET(test_app.access_reconcile)));
        g_assert_cmpstr(gtk_editable_get_text(test_app.access_ports), ==, "8080,8443");
        g_assert_cmpstr(test_app.access_edit_id, ==, "g123-456-789");
    }
    json_object_set_int_member(rule, "expires_at", 0);
    access_fixture_recovery(root, "unmanaged", TRUE);
    g_assert_true(show_access(&test_app, root));
    g_assert_true(gtk_widget_get_sensitive(GTK_WIDGET(test_app.access_submit)));
    access_cancel_edit(NULL, &test_app);
}

static void test_access_withdrawal_unconfirmed(void)
{
    clear_activity(&test_app);
    Operation op = {.app = &test_app, .title = "Stop sharing", .changes = TRUE,
                    .firewall_change = TRUE, .access_withdrawal = TRUE, .control = find_control("firewall")};
    /* Interrupted before the helper could return its own closure result. */
    remember_result(&op, FALSE, 0);
    g_assert_true(g_str_has_prefix(test_app.result_summary, "Closure unconfirmed."));
    g_assert_nonnull(row_button(GTK_WIDGET(test_app.result_window), "Check permission"));
    clear_activity(&test_app);
}

static void test_access_profile_freshness(void)
{
    test_app.access_profile_initialized = FALSE;
    g_clear_pointer(&test_app.firewall_profile, g_free);
    g_autoptr(JsonParser) parser = json_parser_new();
    g_autofree gchar *snapshot = g_strdup_printf("{\"checked_at\":%" G_GINT64_FORMAT ",\"profiles\":{\"active\":\"home\",\"assignments\":{\"firewall\":\"office\"}},\"controls\":{},\"exposures\":{}}", g_get_real_time() / G_USEC_PER_SEC);
    g_assert_true(json_parser_load_from_data(parser, snapshot, -1, NULL));
    render_status(&test_app, json_node_get_object(json_parser_get_root(parser)), NULL);
    g_assert_cmpstr(selected_profile(&test_app, test_app.access_profile), ==, "office");
    render_status(&test_app, NULL, NULL);
    g_assert_cmpstr(selected_profile(&test_app, test_app.access_profile), ==, "office");
    g_assert_cmpstr(test_app.firewall_profile, ==, "office");
    access_cancel_edit(NULL, &test_app);
    test_app.access_edit_id = g_strdup("g123-456-789");
    test_app.access_edit_profile = g_strdup("office");
    for (guint i = 0; i < test_app.profile_ids->len; i++)
        if (g_str_equal(g_ptr_array_index(test_app.profile_ids, i), "home")) gtk_drop_down_set_selected(test_app.access_profile, i);
    g_assert_null(test_app.access_edit_id); g_assert_null(test_app.access_edit_profile);
    g_assert_null(gtk_widget_get_first_child(GTK_WIDGET(test_app.access_rules)));
    gtk_editable_set_text(test_app.access_ports, "8080,8443");
    test_app.access_edit_id = g_strdup("g123-456-789");
    test_app.access_edit_profile = g_strdup("home");
    JsonObject *assignments = object_member(object_member(json_node_get_object(json_parser_get_root(parser)), "profiles"), "assignments");
    json_object_set_string_member(assignments, "firewall", "unmanaged");
    render_status(&test_app, json_node_get_object(json_parser_get_root(parser)), NULL);
    g_assert_cmpstr(selected_profile(&test_app, test_app.access_profile), ==, "home");
    g_assert_cmpstr(test_app.access_edit_id, ==, "g123-456-789");
    g_assert_cmpstr(gtk_editable_get_text(test_app.access_ports), ==, "8080,8443");
    g_assert_false(gtk_widget_get_sensitive(GTK_WIDGET(test_app.access_submit)));
    access_cancel_edit(NULL, &test_app);
}

static void test_private_data_rejection_and_queue(void)
{
    Operation operation = {.app = &test_app, .inspection = ACCESS_INSPECTION, .title = "Translated inspection"};
    test_app.operation = &operation;
    handle_data_log(&test_app, "{\"kind\":\"access\"}");
    g_assert_false(operation.data_seen);
    operation.inspection = CONNECTIONS_INSPECTION;
    handle_data_log(&test_app, "{\"kind\":\"connections\",\"connections\":\"not-an-array\"}");
    g_assert_false(operation.data_seen);
    operation.inspection = CONTAINER_PLAN_INSPECTION;
    handle_data_log(&test_app, "{\"kind\":\"container-plan\",\"id\":\"invalid\",\"token\":\"invalid\"}");
    g_assert_false(operation.data_seen);
    test_app.operation = NULL;
    GtkWidget *dialog = adw_message_dialog_new(test_app.window, "Pending review", "Fixture only");
    test_app.preview = ADW_MESSAGE_DIALOG(dialog);
    test_app.private_refresh = 2U;
    update_actions(&test_app);
    g_assert_cmpuint(test_app.private_refresh_idle, ==, 0);
    test_app.preview = NULL;
    update_actions(&test_app);
    g_assert_cmpuint(test_app.private_refresh_idle, !=, 0);
    g_source_remove(test_app.private_refresh_idle); test_app.private_refresh_idle = 0; test_app.private_refresh = 0;
    gtk_window_destroy(GTK_WINDOW(dialog));
}

static void refresh_test_drain(void)
{
    gint64 deadline = g_get_monotonic_time() + 5 * G_TIME_SPAN_SECOND;
    while ((test_app.operation != NULL || test_app.private_refresh != 0 || test_app.private_refresh_idle != 0) &&
           g_get_monotonic_time() < deadline) { g_main_context_iteration(NULL, FALSE); g_usleep(1000); }
    g_assert_null(test_app.operation);
    g_assert_cmpuint(test_app.private_refresh, ==, 0);
    g_assert_cmpuint(test_app.private_refresh_idle, ==, 0);
}

static void test_lock_clears_private_preview(void)
{
    select_page(&test_app, "overview");
    open_test_session("refresh-session");
    gtk_editable_set_text(test_app.profile_name, "private-copy");
    gtk_list_box_append(test_app.history, gtk_label_new("private-record"));
    gtk_editable_set_text(test_app.access_ports, "8443");
    gtk_text_buffer_set_text(test_app.log, "Private activity", -1);
    adw_action_row_set_subtitle(test_app.editor_permissions, "Private profile");
    g_autoptr(JsonParser) parser = json_parser_new();
    const char *data = "{\"connections\":[{\"uuid\":\"11111111-1111-1111-1111-111111111111\",\"type\":\"wifi\",\"name\":\"Test fixture\",\"active\":true}]}";
    g_assert_true(json_parser_load_from_data(parser, data, -1, NULL));
    g_assert_true(show_connections(&test_app, json_node_get_object(json_parser_get_root(parser))));
    g_assert_nonnull(test_app.connection_data);
    g_autofree gchar *token = g_strnfill(64, 'e');
    g_autoptr(JsonObject) usb = usb_fixture(token, "office", "allowed");
    render_usb_status(&test_app, usb);
    g_assert_nonnull(gtk_list_box_get_row_at_index(test_app.usb_devices, 0));
    g_assert_null(gtk_list_box_get_row_at_index(test_app.usb_devices, 1));
    Request *request = g_new0(Request, 1);
    request->app = &test_app;
    request->title = g_strdup("Private preview");
    request->argv = g_new0(gchar *, 4);
    request->argv[0] = g_strdup(test_executable);
    request->argv[1] = g_strdup("--fixture");
    request->argv[2] = g_strdup("success");
    test_app.preview = ADW_MESSAGE_DIALOG(adw_message_dialog_new(test_app.window, "Private preview", "Fixture"));
    adw_message_dialog_add_responses(test_app.preview, "cancel", "Cancel", "continue", "Continue", NULL);
    adw_message_dialog_set_close_response(test_app.preview, "cancel");
    g_signal_connect(test_app.preview, "response", G_CALLBACK(preview_response), request);
    gtk_window_present(GTK_WINDOW(test_app.preview));
    g_autoptr(GtkWindow) preview = g_object_ref(GTK_WINDOW(test_app.preview));
    g_assert_true(gtk_widget_get_visible(GTK_WIDGET(preview)));
    close_test_session();
    g_assert_false(gtk_widget_get_visible(GTK_WIDGET(preview)));
    g_assert_null(test_app.preview);
    g_assert_null(test_app.operation);
    Session *next = open_test_session("refresh-session");
    g_assert_cmpuint(next->next_request, ==, 0);
    g_assert_null(test_app.pending_request);
    g_assert_cmpstr(gtk_editable_get_text(test_app.profile_name), ==, "");
    g_assert_null(gtk_list_box_get_row_at_index(test_app.history, 0));
    g_assert_cmpstr(gtk_editable_get_text(test_app.access_ports), ==, "");
    g_assert_cmpstr(adw_action_row_get_subtitle(test_app.editor_permissions), ==, "");
    g_assert_cmpint(gtk_text_buffer_get_char_count(test_app.log), ==, 0);
    g_assert_null(gtk_list_box_get_row_at_index(test_app.usb_devices, 0));
    g_assert_false(test_app.usb_cache_valid);
    g_assert_null(test_app.connection_data);
    g_assert_null(test_app.lan_options);
    g_assert_null(gtk_drop_down_get_model(test_app.privacy_connection));
    g_assert_null(gtk_drop_down_get_model(test_app.access_network));
    close_test_session();
}

static void test_cancel_authentication_and_retry(void)
{
    select_page(&test_app, "overview");
    g_autoptr(GOutputStream) pipe = g_memory_output_stream_new_resizable();
    Session pending = {.app = &test_app, .input = pipe};
    test_app.auth_required = TRUE;
    test_app.local_session_ready = TRUE;
    test_app.session = &pending;
    test_app.pending_request = g_new0(Request, 1);
    update_actions(&test_app);
    g_assert_cmpstr(gtk_stack_get_visible_child_name(test_app.access_pages), ==, "locked");
    g_assert_cmpstr(gtk_button_get_label(test_app.unlock_primary), ==, "Cancel");
    g_assert_true(gtk_widget_get_sensitive(GTK_WIDGET(test_app.unlock_primary)));
    g_signal_emit_by_name(test_app.unlock_primary, "clicked");
    g_assert_true(pending.closed);
    g_assert_true(g_output_stream_is_closed(pipe));
    g_assert_null(test_app.pending_request);
    g_assert_false(gtk_widget_get_sensitive(GTK_WIDGET(test_app.unlock_primary)));
    test_app.session = NULL;
    update_actions(&test_app);
    g_assert_cmpstr(gtk_button_get_label(test_app.unlock_primary), ==, "Unlock OctoShield");
    g_assert_true(gtk_widget_get_sensitive(GTK_WIDGET(test_app.unlock_primary)));
    g_assert_nonnull(strstr(gtk_label_get_text(test_app.access_status), "cancelled"));
    g_assert_false(gtk_widget_get_mapped(GTK_WIDGET(test_app.toasts)));
    test_app.auth_required = FALSE;
    test_app.local_session_ready = FALSE;
    update_actions(&test_app);
}

static void test_overview_requests_new_evidence(void)
{
    select_page(&test_app, "overview");
    Session *session = open_test_session("refresh-session");
    refresh_clicked(test_app.access_inspect, &test_app);
    g_assert_nonnull(test_app.operation);
    g_assert_false(test_app.operation->automatic);
    g_assert_true(test_app.operation->status_refresh);
    g_assert_cmpuint(test_app.progress_timer, >, 0);
    refresh_test_drain();
    g_assert_cmpuint(test_app.progress_timer, ==, 0);
    g_assert_cmpuint(session->next_request, ==, 1);
    g_assert_true(session->ready);
    g_assert_null(test_app.result_window);
    refresh_clicked(test_app.access_inspect, &test_app);
    refresh_test_drain();
    g_assert_nonnull(test_app.result_window);
    g_assert_cmpstr(test_app.result_title, ==, "Unable to refresh protections");
    g_assert_null(strstr(test_app.result_summary, "private-network"));
    g_assert_null(strstr(test_app.diagnostic, "private-network"));
    g_autofree gchar *details = log_text();
    g_assert_nonnull(strstr(details, "private-network"));
    close_test_session();
}

static void test_overview_service_warning(void)
{
    g_autoptr(JsonParser) parser = json_parser_new();
    g_assert_true(json_parser_load_from_data(parser, "{\"checked_at\":123,\"profiles\":{\"active\":\"office\",\"assignments\":{\"services\":\"office\"}},"
        "\"controls\":{\"services\":{\"state\":\"active\",\"disabled_by_profile\":true},\"monitor\":{\"state\":\"inactive\"}}}", -1, NULL));
    JsonObject *root = json_node_get_object(json_parser_get_root(parser));
    render_status(&test_app, root, NULL);
    StatusRow *services = g_ptr_array_index(test_app.status_rows, 3);
    g_assert_cmpstr(gtk_label_get_text(services->badge), ==, "Disabled by profile");
    g_assert_null(strstr(gtk_label_get_text(test_app.overview_issues), "Monitoring"));
    g_assert_null(strstr(gtk_label_get_text(test_app.overview_issues), "Services"));
    json_object_set_string_member(object_member(object_member(root, "controls"), "services"), "state", "partial");
    render_status(&test_app, root, NULL);
    g_assert_cmpstr(gtk_label_get_text(services->badge), ==, "Needs attention");
    g_assert_nonnull(strstr(gtk_label_get_text(test_app.overview_issues), "Services"));
    open_test_session("refresh-session");
    review_status_clicked(services->review, &test_app);
    refresh_test_drain();
    g_assert_cmpstr(gtk_stack_get_visible_child_name(test_app.pages), ==, "diagnostics");
    GtkWidget *list = GTK_WIDGET(test_app.diagnostics_findings);
    GtkWidget *row = gtk_widget_get_first_child(list);
    g_assert_true(ADW_IS_EXPANDER_ROW(row));
    g_assert_true(adw_expander_row_get_expanded(ADW_EXPANDER_ROW(row)));
    g_assert_true(widget_has_label_text(row, "cups.service"));
    g_assert_true(widget_has_label_text(row, "Expected masked and stopped. Observed enabled, active."));
    g_assert_true(widget_has_label_text(row, "Review the external change with your administrator."));
    g_assert_true(widget_has_label_text(list, "ssh.service"));
    GtkWidget *focus = gtk_window_get_focus(test_app.window);
    g_assert_nonnull(focus);
    g_assert_true(focus == row || gtk_widget_is_ancestor(focus, row));

    GtkWidget *recheck = widget_find_label(row, "Recheck this service");
    g_assert_nonnull(recheck);
    g_signal_emit_by_name(gtk_widget_get_ancestor(recheck, GTK_TYPE_BUTTON), "clicked");
    refresh_test_drain();
    g_assert_true(widget_has_label_text(list, "cups.service"));
    g_assert_false(widget_has_label_text(list, "ssh.service"));
    g_assert_true(widget_has_label_text(list, "Review this difference"));
    refresh_clicked(test_app.access_inspect, &test_app);
    refresh_test_drain();
    g_assert_true(widget_has_label_text(list, "Expected masked and stopped. Observed masked, inactive."));
    g_assert_true(widget_has_label_text(list, "No change is required for this unit."));
    g_assert_false(widget_has_label_text(list, "Review this difference"));
    g_assert_false(widget_has_label_text(list, "ssh.service"));

    select_page(&test_app, "overview");
    test_app.alert_topic = "services";
    review_notification(&test_app);
    refresh_test_drain();
    g_assert_true(widget_has_label_text(list, "Review this difference"));
    g_assert_true(widget_has_label_text(list, "ssh.service"));
    close_test_session();
    select_page(&test_app, "overview");
}

static void test_alert_rechecks_same_service(void)
{
    select_page(&test_app, "overview");
    open_test_session("refresh-session");
    test_app.alert_topic = "containers";
    test_app.alert_targets = g_strsplit("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ",", -1);
    review_notification(&test_app);
    refresh_test_drain();
    GtkWidget *list = GTK_WIDGET(test_app.diagnostics_findings);
    g_assert_true(widget_has_label_text(list, "demo / web"));
    g_assert_true(adw_expander_row_get_expanded(ADW_EXPANDER_ROW(gtk_widget_get_first_child(list))));
    refresh_clicked(test_app.access_inspect, &test_app);
    refresh_test_drain();
    g_assert_cmpstr(gtk_label_get_text(test_app.diagnostics_summary), ==, "Service has disappeared");
    g_assert_false(widget_has_label_text(list, "demo / web"));
    g_assert_true(widget_has_label_text(list, "Show all findings"));
    g_assert_null(test_app.container_apply);
    close_test_session();
    g_assert_cmpstr(test_app.diagnostics_target, ==, "");
}

static void test_profile_copy_target(void)
{
    select_page(&test_app, "overview");
    open_test_session("refresh-session");
    guint office;
    g_assert_true(g_ptr_array_find_with_equal_func(test_app.profile_ids, "office", g_str_equal, &office));
    gtk_drop_down_set_selected(test_app.edit_profile, office);
    g_assert_false(profile_removable(&test_app, "office"));
    const char *invalid[] = {"office", "legacy", "unmanaged", "Travel", "-test", "abcdefghijklmnopqrstuvwxyz1234567"};
    for (guint i = 0; i < G_N_ELEMENTS(invalid); i++) {
        gtk_editable_set_text(test_app.profile_name, invalid[i]);
        g_assert_false(gtk_widget_get_sensitive(test_app.profile_create));
        g_assert_true(gtk_widget_get_visible(GTK_WIDGET(test_app.profile_issue)));
    }
    gtk_editable_set_text(test_app.profile_name, "travel");
    g_assert_true(gtk_widget_get_sensitive(test_app.profile_create));
    g_signal_emit_by_name(test_app.profile_create, "clicked");
    g_assert_nonnull(test_app.operation);
    /* The real helper refreshes the status catalog before signaling completion. */
    g_autoptr(JsonParser) parser = json_parser_new();
    g_assert_true(json_parser_load_from_data(parser, "[{\"id\":\"conference\"},{\"id\":\"public\"},{\"id\":\"office\"},{\"id\":\"home\"},{\"id\":\"travel\"}]", -1, NULL));
    update_catalog(&test_app, json_node_get_array(json_parser_get_root(parser)));
    refresh_test_drain();
    g_assert_cmpstr(selected_profile(&test_app, test_app.edit_profile), ==, "travel");
    GtkDropDown *printing = g_hash_table_lookup(test_app.setting_choices, "services.printing");
    g_assert_cmpuint(gtk_drop_down_get_selected(printing), ==, 2);
    gtk_drop_down_set_selected(printing, 1);
    GtkDropDown *automatic = g_hash_table_lookup(test_app.setting_choices, "network.autoconnect");
    gtk_drop_down_set_selected(automatic, 1);
    g_assert_true(test_app.profile_dirty);
    update_catalog(&test_app, json_node_get_array(json_parser_get_root(parser)));
    g_assert_cmpuint(gtk_drop_down_get_selected(automatic), ==, 1);
    guint previous_usb = gtk_drop_down_get_selected(test_app.usb_enroll_profile);
    gtk_expander_set_expanded(test_app.editor_usb, TRUE);
    gtk_expander_set_expanded(test_app.editor_connections, TRUE);
    g_assert_true(widget_has_label_text(GTK_WIDGET(test_app.editor_usb), "Travel devices · assigned to office"));
    g_assert_true(widget_has_label_text(GTK_WIDGET(test_app.editor_connections), "Travel connections · assigned to office"));
    g_assert_cmpuint(gtk_drop_down_get_selected(test_app.usb_enroll_profile), ==, previous_usb);
    g_assert_null(test_app.operation);
    select_access_profile("office");
    g_assert_true(confirm_leave(&test_app, "profile-firewall"));
    gtk_window_close(GTK_WINDOW(test_app.preview));
    g_assert_cmpstr(selected_profile(&test_app, test_app.access_profile), ==, "office");
    g_assert_cmpstr(selected_profile(&test_app, test_app.edit_profile), ==, "travel");
    g_assert_true(confirm_leave(&test_app, "overview"));
    gtk_window_close(GTK_WINDOW(test_app.preview));
    g_assert_true(test_app.profile_dirty);
    g_assert_true(gtk_widget_get_sensitive(test_app.profile_save));
    g_signal_emit_by_name(test_app.profile_save, "clicked");
    refresh_test_drain();
    g_assert_false(test_app.profile_dirty);
    open_profile_editor(&test_app, "travel");
    refresh_test_drain();
    g_assert_cmpuint(gtk_drop_down_get_selected(printing), ==, 1);
    g_assert_cmpuint(gtk_drop_down_get_selected(automatic), ==, 1);
    open_profile_editor(&test_app, "travel");
    gtk_drop_down_set_selected(test_app.edit_profile, 2);
    refresh_test_drain();
    g_assert_null(gtk_expander_get_child(test_app.editor_usb));
    g_assert_null(gtk_expander_get_child(test_app.editor_connections));
    g_assert_cmpstr(adw_action_row_get_subtitle(test_app.editor_permissions), ==, "");
    gtk_drop_down_set_selected(test_app.edit_profile, 4);
    g_assert_true(json_parser_load_from_data(parser, "[{\"id\":\"conference\"},{\"id\":\"public\"},{\"id\":\"office\"},{\"id\":\"home\"}]", -1, NULL));
    update_catalog(&test_app, json_node_get_array(json_parser_get_root(parser)));
    g_assert_null(selected_profile(&test_app, test_app.edit_profile));
    g_assert_cmpuint(gtk_drop_down_get_selected(printing), ==, GTK_INVALID_LIST_POSITION);
    close_test_session();
}

static void test_transient_progress_and_private_result(void)
{
    g_assert_null(test_app.operation);
    clear_activity(&test_app);
    select_page(&test_app, "overview");
    g_assert_false(gtk_widget_is_ancestor(test_app.progress, GTK_WIDGET(test_app.toasts)));
    int height = gtk_widget_get_height(GTK_WIDGET(test_app.window));
    Operation op = {.app = &test_app, .title = "Fixture inspection", .automatic = TRUE};
    test_app.operation = &op;
    show_progress(&test_app);
    g_assert_false(gtk_widget_get_visible(test_app.progress));
    op.automatic = FALSE;
    show_progress(&test_app);
    g_assert_true(gtk_widget_get_visible(test_app.progress));
    g_assert_true(GTK_IS_PROGRESS_BAR(test_app.progress));
    g_assert_cmpstr(gtk_progress_bar_get_text(GTK_PROGRESS_BAR(test_app.progress)), ==, op.title);
    g_assert_cmpint(gtk_widget_get_height(GTK_WIDGET(test_app.window)), ==, height);
    end_progress(&test_app);
    test_app.operation = NULL;
    g_assert_false(gtk_widget_get_visible(test_app.progress));
    op.title = "Private synthetic target";
    op.change_started = op.changes = op.done_seen = TRUE;
    op.exit_code = 4;
    op.privacy_save = op.connection_change = TRUE;
    op.control = find_control("network");
    remember_result(&op, TRUE, 0);
    g_assert_null(test_app.result_window);
    clear_activity(&test_app);
    append_log(&test_app, "Private synthetic target /tmp/private-test-item 192.0.2.123");
    remember_result(&op, FALSE, 4);
    g_assert_nonnull(test_app.result_window);
    GtkWidget *window = GTK_WIDGET(test_app.result_window);
    GtkWidget *label = widget_find_label(window, "Technical details");
    g_assert_nonnull(label);
    GtkWidget *expander = gtk_widget_get_ancestor(label, GTK_TYPE_EXPANDER);
    g_assert_true(GTK_IS_EXPANDER(expander));
    g_assert_false(gtk_expander_get_expanded(GTK_EXPANDER(expander)));
    g_assert_cmpstr(test_app.result_title, ==, "Unable to update connection");
    g_assert_nonnull(row_button(window, op.control->action));
    g_assert_null(strstr(test_app.result_summary, "Private synthetic target"));
    GtkButton *copy = row_button(window, "Copy diagnostic report");
    g_signal_emit_by_name(copy, "clicked");
    g_assert_cmpstr(gtk_button_get_label(copy), ==, "Redacted report copied");
    g_assert_nonnull(strstr(test_app.diagnostic, "Partially applied"));
    g_assert_null(strstr(test_app.diagnostic, "Private synthetic target"));
    g_assert_null(strstr(test_app.diagnostic, "192.0.2.123"));
    g_assert_null(strstr(test_app.diagnostic, "/tmp"));
    for (guint i = 0; i < 3; i++) {
        g_signal_emit_by_name(row_button(GTK_WIDGET(test_app.result_window), "Close"), "clicked");
        g_assert_null(test_app.result_window);
        result_clicked(NULL, &test_app);
        g_assert_nonnull(test_app.result_window);
    }
    clear_activity(&test_app);
    op.privacy_save = FALSE;
    op.firewall_change = op.connection_change = op.profile_switch = TRUE;
    op.control = find_control("usb");
    remember_result(&op, FALSE, 4);
    g_assert_nonnull(strstr(test_app.result_summary, "USB"));
    g_assert_nonnull(row_button(GTK_WIDGET(test_app.result_window), "Retry switch"));
    g_assert_nonnull(strstr(test_app.diagnostic, "Area: USB"));
    g_assert_null(strstr(test_app.diagnostic, "Firewall"));
    clear_activity(&test_app);
    op.profile_switch = FALSE;
    op.usb_setup = TRUE;
    remember_result(&op, FALSE, 6);
    g_assert_nonnull(row_button(GTK_WIDGET(test_app.result_window), "Set up USB protection"));
    g_autoptr(GError) error = g_error_new_literal(G_SPAWN_ERROR, G_SPAWN_ERROR_NOENT, "Missing /tmp/private-test-item");
    desktop_failure(&test_app, "Unable to start", "Check the installation.", error);
    g_assert_nonnull(test_app.result_window);
    g_assert_nonnull(strstr(test_app.diagnostic, "Process launch failed"));
    g_assert_null(strstr(test_app.diagnostic, "private-test-item"));
    g_assert_null(strstr(test_app.result_summary, "private-test-item"));
    clear_activity(&test_app);
    g_assert_null(test_app.result_window);
    g_assert_null(test_app.diagnostic);
    g_assert_cmpint(gtk_text_buffer_get_char_count(test_app.log), ==, 0);
}

static void settle_window(void)
{
    const gint64 until = g_get_monotonic_time() + 350 * G_TIME_SPAN_MILLISECOND;
    while (g_get_monotonic_time() < until) {
        while (g_main_context_iteration(NULL, FALSE)) { }
        g_usleep(1000);
    }
}

static void test_privacy_review_pages(void)
{
    select_page(&test_app, "overview");
    /* Start a new session after the missing-selection fixture. */
    clear_private_state(&test_app);
    Session *session = open_test_session("privacy-session");
    StatusRow *network = g_ptr_array_index(test_app.status_rows, 2);
    network->issue = FALSE;
    review_status_clicked(network->review, &test_app);
    refresh_test_drain();
    g_assert_cmpstr(gtk_stack_get_visible_child_name(test_app.pages), ==, "privacy");
    g_assert_cmpstr(string_member(selected_connection(&test_app), "name", NULL), ==, "Wired");
    g_assert_true(gtk_widget_get_visible(test_app.privacy_next));
    g_assert_false(gtk_widget_get_visible(GTK_WIDGET(test_app.privacy_findings)));
    guint64 before = session->next_request;
    g_signal_emit_by_name(test_app.privacy_recheck, "clicked");
    g_assert_true(test_app.operation && test_app.operation->status_refresh);
    refresh_test_drain();
    g_assert_cmpuint(session->next_request, ==, before + 2);
    g_assert_true(test_app.connections_loaded);
    select_page(&test_app, "overview");
    GtkWidget *menu = GTK_WIDGET(gtk_menu_button_get_popover(network->more));
    g_signal_emit_by_name(row_button(menu, "Edit privacy settings"), "clicked");
    refresh_test_drain();
    g_assert_nonnull(test_app.privacy_target);
    g_assert_false(gtk_widget_get_sensitive(test_app.privacy_save));
    select_page(&test_app, "overview");
    g_assert_null(test_app.privacy_target);
    network->issue = TRUE;
    review_status_clicked(network->review, &test_app);
    refresh_test_drain();
    g_assert_cmpstr(string_member(selected_connection(&test_app), "uuid", NULL), ==, OFFLINE_UUID);
    g_assert_true(gtk_widget_get_visible(GTK_WIDGET(test_app.privacy_findings)));
    g_assert_null(test_app.preview);
    GtkButton *decision = row_button(GTK_WIDGET(test_app.privacy_findings), "Use profile");
    g_assert_true(gtk_widget_get_visible(test_app.privacy_first));
    g_assert_false(gtk_widget_get_visible(test_app.privacy_next));
    g_signal_emit_by_name(decision, "clicked");
    refresh_test_drain();
    g_assert_cmpstr(string_member(selected_connection(&test_app), "uuid", NULL), ==, OFFLINE_UUID);
    g_assert_cmpuint(gtk_drop_down_get_selected(test_app.privacy_discovery), ==, 1);
    g_assert_null(gtk_widget_get_first_child(GTK_WIDGET(test_app.privacy_findings)));
    g_signal_emit_by_name(test_app.privacy_first, "clicked");
    refresh_test_drain();
    g_assert_true(gtk_widget_get_visible(test_app.privacy_next));
    g_assert_cmpstr(string_member(selected_connection(&test_app), "name", NULL), ==, "Wired");
    /* The later page is now healthy. A notification should return to the
     * outstanding review on page one without a second scan. */
    network->issue = FALSE;
    test_app.alert_topic = "network";
    review_notification(&test_app);
    refresh_test_drain();
    g_assert_null(test_app.privacy_fallback);
    g_assert_true(gtk_widget_get_visible(test_app.privacy_next));
    g_assert_nonnull(strstr(gtk_label_get_text(test_app.privacy_summary), "Resolver unavailable"));
    g_signal_emit_by_name(test_app.privacy_next, "clicked");
    refresh_test_drain();
    g_assert_cmpuint(gtk_drop_down_get_selected(test_app.privacy_discovery), ==, 1);
    queue_private_refresh(&test_app, CONNECTIONS_INSPECTION);
    refresh_test_drain();
    g_assert_null(selected_connection(&test_app));
    g_assert_nonnull(strstr(gtk_label_get_text(test_app.privacy_summary), "disappeared"));
    g_assert_false(gtk_widget_get_sensitive(test_app.privacy_save));
    queue_private_refresh(&test_app, CONNECTIONS_INSPECTION);
    refresh_test_drain();
    g_assert_null(selected_connection(&test_app));
    close_test_session();
    g_assert_cmpstr(test_app.privacy_cursor, ==, "");
    g_assert_cmpstr(test_app.privacy_next_cursor, ==, "");
    select_page(&test_app, "overview");
}

static void test_offline_privacy_draft(void)
{
    select_page(&test_app, "privacy");
    g_autoptr(JsonParser) parser = json_parser_new();
    const char *offline = "22222222-2222-2222-2222-222222222222";
    const char *data =
        "{\"profile\":\"office\",\"connections\":["
        "{\"uuid\":\"11111111-1111-1111-1111-111111111111\",\"name\":\"Wired lab\",\"type\":\"ethernet\",\"active\":true,"
        "\"token\":\"" OFFLINE_TOKEN "\",\"autoconnect\":\"yes\",\"mdns\":\"2\",\"llmnr\":\"2\","
        "\"runtime\":{\"state\":\"unknown\",\"summary\":\"DNS discovery cannot be verified.\"}},"
        "{\"uuid\":\"22222222-2222-2222-2222-222222222222\",\"name\":\"Workshop\",\"type\":\"wifi\",\"active\":false,\"review\":true,"
        "\"token\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
        "\"autoconnect\":\"yes\",\"mdns\":\"0\",\"llmnr\":\"2\",\"mac\":\"stable\",\"expected\":{\"autoconnect\":\"no\"},"
        "\"runtime\":{\"state\":\"inactive\",\"summary\":\"Offline. Saved settings are available.\"}}],"
        "\"findings\":[{\"uuid\":\"22222222-2222-2222-2222-222222222222\",\"field\":\"autoconnect\",\"expected\":\"Off\",\"saved\":\"On\"},"
        "{\"uuid\":\"\",\"field\":\"shared\",\"expected\":\"Recorded configuration\",\"saved\":\"Changed configuration\"}]}";
    g_assert_true(json_parser_load_from_data(parser, data, -1, NULL));
    JsonObject *root = json_node_get_object(json_parser_get_root(parser));
    g_assert_true(show_connections(&test_app, root));
    gtk_drop_down_set_selected(test_app.privacy_connection, 1);
    g_assert_true(show_connections(&test_app, root));
    g_assert_cmpuint(gtk_drop_down_get_selected(test_app.privacy_connection), ==, 1);
    gtk_drop_down_set_selected(test_app.privacy_connection, 0);
    g_assert_cmpstr(gtk_label_get_text(test_app.privacy_summary), ==, "DNS discovery cannot be verified.");
    g_assert_false(gtk_widget_get_visible(test_app.privacy_mac_row));
    g_assert_false(gtk_widget_get_visible(test_app.privacy_connect));
    g_assert_false(gtk_widget_get_visible(gtk_widget_get_first_child(GTK_WIDGET(test_app.privacy_findings))));
    g_assert_false(gtk_widget_get_visible(GTK_WIDGET(test_app.privacy_discovery)));
    g_assert_true(gtk_widget_get_visible(test_app.privacy_edit));
    g_assert_false(gtk_widget_get_visible(test_app.privacy_save));
    /* Resolver visibility is independent of changing the saved configuration. */
    g_assert_true(gtk_widget_get_sensitive(test_app.privacy_edit));
    g_signal_emit_by_name(test_app.privacy_edit, "clicked");
    gtk_drop_down_set_selected(test_app.privacy_discovery, 1);
    g_assert_true(gtk_widget_get_sensitive(test_app.privacy_save));
    test_app.review_focus = "network";
    g_assert_true(show_connections(&test_app, root));
    focus_reviewed_row(&test_app);
    g_assert_cmpuint(gtk_drop_down_get_selected(test_app.privacy_connection), ==, 0);
    g_auto(GStrv) connected = privacy_request(&test_app, selected_connection(&test_app), -1, NULL);
    g_assert_nonnull(connected);
    g_assert_cmpstr(connected[2], ==, "11111111-1111-1111-1111-111111111111");
    g_assert_cmpstr(connected[5], ==, "false");
    g_signal_emit_by_name(test_app.privacy_discard, "clicked");
    g_assert_cmpuint(gtk_drop_down_get_selected(test_app.privacy_discovery), ==, 0);
    g_assert_true(show_connections(&test_app, root));
    g_assert_cmpuint(gtk_drop_down_get_selected(test_app.privacy_connection), ==, 0);
    JsonObject *wired = json_array_get_object_element(array_member(root, "connections"), 0);
    json_object_set_string_member(object_member(wired, "runtime"), "state", "pending");
    test_app.review_focus = "network";
    g_assert_true(show_connections(&test_app, root));
    focus_reviewed_row(&test_app);
    g_assert_cmpuint(gtk_drop_down_get_selected(test_app.privacy_connection), ==, 1);
    GtkStringList *choices = GTK_STRING_LIST(gtk_drop_down_get_model(test_app.privacy_connection));
    g_assert_null(strstr(gtk_string_list_get_string(choices, 0), "Review"));
    g_assert_nonnull(strstr(gtk_string_list_get_string(choices, 1), "Review"));
    g_assert_cmpstr(string_member(selected_connection(&test_app), "uuid", NULL), ==, offline);
    g_assert_true(gtk_widget_get_visible(test_app.privacy_mac_row));
    g_assert_true(gtk_widget_get_visible(test_app.privacy_connect));
    g_assert_cmpstr(gtk_button_get_label(GTK_BUTTON(test_app.privacy_connect)), ==, "Connect…");
    g_assert_true(widget_has_label_text(GTK_WIDGET(test_app.privacy_findings), "Use profile"));
    g_assert_true(widget_has_label_text(GTK_WIDGET(test_app.privacy_findings), "Approve & remember"));
    g_assert_cmpuint(gtk_drop_down_get_selected(test_app.privacy_discovery), ==, 2);
    g_auto(GStrv) restore = privacy_request(&test_app, selected_connection(&test_app), 0, "restore");
    g_assert_nonnull(restore);
    g_assert_cmpstr(restore[2], ==, offline);
    g_assert_cmpstr(restore[4], ==, "restore");
    g_assert_cmpstr(restore[5], ==, "keep");
    g_auto(GStrv) keep = privacy_request(&test_app, selected_connection(&test_app), 0, "accept");
    g_assert_nonnull(keep);
    g_assert_cmpstr(keep[2], ==, offline);
    g_assert_cmpstr(keep[4], ==, "accept");
    g_assert_cmpstr(keep[5], ==, "keep");
    g_signal_emit_by_name(test_app.privacy_edit, "clicked");
    g_assert_true(gtk_widget_get_visible(test_app.privacy_save));
    g_assert_false(gtk_widget_get_sensitive(test_app.privacy_save));
    g_assert_true(gtk_widget_get_visible(GTK_WIDGET(test_app.privacy_discovery)));
    g_assert_false(gtk_widget_get_sensitive(GTK_WIDGET(test_app.privacy_connection)));
    g_assert_cmpuint(g_list_model_get_n_items(gtk_drop_down_get_model(test_app.privacy_mac)), ==, 2);
    gtk_drop_down_set_selected(test_app.privacy_autoconnect, 1);
    g_assert_true(gtk_widget_get_sensitive(test_app.privacy_save));
    g_signal_emit_by_name(test_app.privacy_discard, "clicked");
    g_assert_cmpuint(gtk_drop_down_get_selected(test_app.privacy_autoconnect), ==, 0);
    g_assert_false(gtk_widget_get_visible(test_app.privacy_save));
    g_assert_true(gtk_widget_get_sensitive(GTK_WIDGET(test_app.privacy_connection)));
    g_signal_emit_by_name(test_app.privacy_edit, "clicked");
    gtk_drop_down_set_selected(test_app.privacy_autoconnect, 1);
    gtk_drop_down_set_selected(test_app.privacy_mac, 1);
    g_assert_true(show_connections(&test_app, root));
    g_auto(GStrv) edit = privacy_request(&test_app, selected_connection(&test_app), -1, NULL);
    g_assert_nonnull(edit);
    g_assert_cmpstr(edit[2], ==, offline);
    g_assert_cmpstr(edit[4], ==, "false");
    g_assert_cmpstr(edit[5], ==, "keep");
    g_assert_cmpstr(edit[6], ==, "permanent");
    JsonArray *items = array_member(root, "connections");
    json_object_set_string_member(json_array_get_object_element(items, 1), "token",
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    g_assert_true(show_connections(&test_app, root));
    g_assert_false(gtk_widget_get_sensitive(test_app.privacy_save));
    g_assert_null(privacy_request(&test_app, selected_connection(&test_app), -1, NULL));
    json_array_remove_element(items, 1);
    for (guint i = 0; i < 2; i++) {
        g_assert_true(show_connections(&test_app, root));
        g_assert_null(selected_connection(&test_app));
        g_assert_cmpstr(test_app.privacy_target, ==, offline);
        g_assert_false(gtk_widget_get_sensitive(test_app.privacy_save));
    }
    privacy_discard_clicked(NULL, &test_app);
    g_assert_null(test_app.privacy_target);
    select_page(&test_app, "overview");
}

static void test_privacy_runtime_review(void)
{
    clear_private_state(&test_app);
    select_page(&test_app, "privacy");
    g_autoptr(JsonParser) parser = json_parser_new();
    const char *data = "{\"profile\":\"office\",\"findings\":[],\"connections\":[{\"uuid\":\"" OFFLINE_UUID "\","
        "\"token\":\"" OFFLINE_TOKEN "\",\"type\":\"wifi\",\"active\":true,\"autoconnect\":\"yes\","
        "\"mdns\":\"2\",\"llmnr\":\"2\",\"mac\":\"stable\",\"runtime\":{\"state\":\"verified\","
        "\"summary\":\"Ubuntu limits local discovery (LLMNR).\"}}]}";
    g_assert_true(json_parser_load_from_data(parser, data, -1, NULL));
    JsonObject *root = json_node_get_object(json_parser_get_root(parser));
    g_assert_true(show_connections(&test_app, root));
    g_assert_nonnull(strstr(gtk_label_get_text(test_app.privacy_source), "LLMNR"));
    g_assert_false(gtk_widget_get_visible(test_app.privacy_recheck));
    g_assert_false(gtk_widget_get_visible(test_app.privacy_connect));
    g_signal_emit_by_name(test_app.privacy_edit, "clicked");
    g_assert_false(gtk_widget_get_sensitive(test_app.privacy_save));
    g_assert_nonnull(gtk_widget_get_tooltip_text(test_app.privacy_save));
    select_page(&test_app, "overview");
    g_assert_null(test_app.privacy_target);
    select_page(&test_app, "privacy");
    JsonObject *runtime = object_member(json_array_get_object_element(array_member(root, "connections"), 0), "runtime");
    json_object_set_string_member(runtime, "state", "pending");
    json_object_set_string_member(runtime, "summary", "Ubuntu allows more local discovery than saved (LLMNR).");
    g_assert_true(show_connections(&test_app, root));
    g_assert_true(gtk_widget_get_visible(test_app.privacy_recheck));
    g_assert_false(gtk_widget_get_visible(test_app.privacy_connect));
    g_assert_false(gtk_widget_get_visible(GTK_WIDGET(test_app.privacy_findings)));
    json_object_set_boolean_member(runtime, "reconnect", TRUE);
    g_assert_true(show_connections(&test_app, root));
    g_assert_false(gtk_widget_get_visible(test_app.privacy_recheck));
    g_assert_true(gtk_widget_get_visible(test_app.privacy_connect));
    clear_private_state(&test_app);
    select_page(&test_app, "overview");
}

static void test_privacy_review_shared(void)
{
    select_page(&test_app, "privacy");
    g_autoptr(JsonParser) parser = json_parser_new();
    const char *data =
        "{\"profile\":\"office\",\"connections\":[{\"uuid\":\"" OFFLINE_UUID "\",\"active\":false,"
        "\"token\":\"" OFFLINE_TOKEN "\",\"autoconnect\":\"yes\"}],"
        "\"findings\":[{\"uuid\":\"" OFFLINE_UUID "\",\"field\":\"autoconnect\",\"recorded\":\"Off\",\"expected\":\"On\",\"saved\":\"On\"}]}";
    g_assert_true(json_parser_load_from_data(parser, data, -1, NULL));
    JsonObject *root = json_node_get_object(json_parser_get_root(parser));
    test_app.review_focus = "network";
    g_assert_true(show_connections(&test_app, root));
    focus_reviewed_row(&test_app);
    GtkWidget *list = GTK_WIDGET(test_app.privacy_findings);
    g_assert_false(gtk_expander_get_expanded(test_app.privacy_details));
    g_assert_true(widget_has_label_text(list, "Changed settings already match the profile"));
    g_assert_false(widget_has_label_text(list, "Use profile"));
    g_assert_false(widget_has_label_text(list, "Approve & remember"));
    JsonObject *finding = json_array_get_object_element(array_member(root, "findings"), 0);
    json_object_set_string_member(finding, "field", "shared");
    json_object_set_string_member(finding, "uuid", "");
    json_object_set_boolean_member(finding, "mismatch", TRUE);
    json_object_set_boolean_member(finding, "external", TRUE);
    json_array_remove_element(array_member(root, "connections"), 0);
    g_assert_true(show_connections(&test_app, root));
    g_assert_true(gtk_widget_get_visible(list));
    g_assert_true(widget_has_label_text(list, "Shared privacy settings differ from the profile"));
    g_assert_true(widget_has_label_text(list, "Review…"));
    json_object_set_boolean_member(finding, "external", FALSE);
    g_assert_true(show_connections(&test_app, root));
    GtkButton *button = row_button(list, "Apply network profile…");
    g_assert_cmpstr(g_object_get_data(G_OBJECT(button), "profile"), ==, "office");
    clear_private_state(&test_app);
    g_assert_null(gtk_widget_get_first_child(list));
    select_page(&test_app, "overview");
}

static void check_locked_width(void)
{
    gtk_stack_set_visible_child_name(test_app.access_pages, "locked");
    settle_window();
    GtkWidget *column = gtk_widget_get_parent(GTK_WIDGET(test_app.access_status));
    GtkWidget *backdrop = gtk_widget_get_first_child(column);
    g_assert_cmpint(gtk_widget_get_width(backdrop), >, 0);
    g_assert_cmpint(gtk_widget_get_width(backdrop), ==, gtk_widget_get_width(gtk_widget_get_parent(column)));
    gtk_stack_set_visible_child_name(test_app.access_pages, "application");
}

static void test_adaptive_window(void)
{
    GtkSettings *settings = gtk_settings_get_default();
    g_autofree gchar *font = NULL;
    g_object_get(settings, "gtk-font-name", &font, NULL);
    if (g_getenv("ADW_DEBUG_HIGH_CONTRAST") != NULL)
        g_assert_true(adw_style_manager_get_high_contrast(test_app.style_manager));
    gtk_window_set_default_size(test_app.window, 1366, 768);
    settle_window();
    g_assert_false(adw_overlay_split_view_get_collapsed(test_app.split));
    check_locked_width();
    g_object_set(settings, "gtk-font-name", "Sans 14", NULL);
    gtk_window_set_default_size(test_app.window, 800, 600);
    settle_window();
    g_assert_true(adw_overlay_split_view_get_collapsed(test_app.split));
    g_assert_cmpint(gtk_widget_get_width(GTK_WIDGET(test_app.window)), <=, 800);
    g_assert_cmpint(gtk_widget_get_height(GTK_WIDGET(test_app.window)), <=, 600);
    check_locked_width();
    adw_overlay_split_view_set_show_sidebar(test_app.split, FALSE);
    settle_window();
    g_assert_false(adw_overlay_split_view_get_show_sidebar(test_app.split));
    g_assert_true(window_key(NULL, GDK_KEY_F9, 0, 0, &test_app));
    settle_window();
    g_assert_true(adw_overlay_split_view_get_show_sidebar(test_app.split));
    g_assert_null(gtk_list_box_get_row_at_index(test_app.navigation, 5));
    for (int i = 0; i < 5; i++) {
        GtkListBoxRow *row = gtk_list_box_get_row_at_index(test_app.navigation, i);
        g_assert_nonnull(row);
        gtk_list_box_select_row(test_app.navigation, row);
        GtkStackPage *page = gtk_stack_get_page(test_app.pages, gtk_stack_get_visible_child(test_app.pages));
        g_assert_true(widget_has_label_text(GTK_WIDGET(row), gtk_stack_page_get_title(page)));
        g_assert_cmpstr(gtk_stack_page_get_name(page), !=, "diagnostics");
    }
    g_assert_false(adw_overlay_split_view_get_show_sidebar(test_app.split));
    settle_window();
    g_assert_true(window_key(NULL, GDK_KEY_F9, 0, 0, &test_app));
    settle_window();
    g_assert_true(adw_overlay_split_view_get_show_sidebar(test_app.split));
    g_assert_cmpstr(gtk_stack_get_visible_child_name(test_app.pages), ==, "protections");
    g_signal_emit_by_name(test_app.navigation, "row-activated", gtk_list_box_get_selected_row(test_app.navigation));
    g_assert_false(adw_overlay_split_view_get_show_sidebar(test_app.split));
    select_page(&test_app, "overview");
    settle_window();
    g_object_set(settings, "gtk-font-name", font, NULL);
    gtk_window_set_default_size(test_app.window, 1100, 736);
    settle_window();
}

static void test_refresh_navigation_and_failures(void)
{
    g_assert_null(test_app.operation);
    test_app.auth_required = FALSE;
    select_page(&test_app, "overview");
    select_access_profile("office");
    if (test_app.private_refresh_idle != 0) g_source_remove(test_app.private_refresh_idle);
    test_app.private_refresh_idle = 0; test_app.private_refresh = 0; test_app.private_refresh_manual = 0;
    test_app.access_loaded = FALSE; test_app.connections_loaded = FALSE;
    test_app.access_checked_at = 0; test_app.connections_checked_at = 0;
    clear_activity(&test_app);
    gtk_text_buffer_set_text(test_app.log, "Previous reviewed Office operation", -1);
    Session *session = open_test_session("refresh-session");
    select_page(&test_app, "privacy");
    gint64 deadline = g_get_monotonic_time() + 5 * G_TIME_SPAN_SECOND;
    while (test_app.operation == NULL && g_get_monotonic_time() < deadline) { g_main_context_iteration(NULL, FALSE); g_usleep(1000); }
    g_assert_nonnull(test_app.operation);
    g_assert_cmpuint(test_app.operation->inspection, ==, 2U);
    select_page(&test_app, "overview"); select_page(&test_app, "office"); select_page(&test_app, "privacy");
    refresh_test_drain();
    g_assert_cmpuint(session->next_request, ==, 2);
    g_assert_true(test_app.connections_loaded); g_assert_true(test_app.access_loaded);
    for (guint i = 0; i < 4; i++) { select_page(&test_app, "office"); select_page(&test_app, "privacy"); }
    refresh_test_drain();
    g_assert_cmpuint(session->next_request, ==, 2);
    g_assert_false(gtk_widget_get_visible(test_app.progress));
    g_autofree gchar *original = log_text();
    g_assert_cmpstr(original, ==, "Previous reviewed Office operation");

    queue_private_refresh(&test_app, CONNECTIONS_INSPECTION);
    refresh_test_drain();
    g_assert_cmpuint(session->next_request, ==, 3);
    g_assert_null(test_app.result_window);
    g_assert_false(gtk_widget_get_visible(test_app.progress));
    g_autofree gchar *manual = log_text();
    g_assert_nonnull(strstr(manual, "Read-only inspection"));
    test_app.connections_checked_at = g_get_monotonic_time() - PRIVATE_INSPECTION_MAX_AGE - 1;
    select_page(&test_app, "overview"); select_page(&test_app, "privacy");
    refresh_test_drain();
    g_assert_cmpuint(session->next_request, ==, 4);
    g_autofree gchar *automatic = log_text();
    g_assert_cmpstr(automatic, ==, manual);
    g_assert_false(gtk_widget_get_visible(test_app.progress));

    /* The fifth response is malformed. A successful child exit cannot make
     * it current, and a later page visit must retry rather than cache failure. */
    test_app.connections_loaded = FALSE;
    select_page(&test_app, "overview"); select_page(&test_app, "privacy");
    refresh_test_drain();
    g_assert_cmpuint(session->next_request, ==, 5);
    g_assert_false(test_app.connections_loaded);
    g_assert_null(test_app.result_window);
    g_assert_nonnull(test_app.result_summary);
    g_assert_true(gtk_widget_get_visible(test_app.activity_button));
    g_autofree gchar *failure = log_text();
    g_assert_nonnull(strstr(failure, "could not be displayed safely"));
    select_page(&test_app, "overview"); select_page(&test_app, "privacy");
    refresh_test_drain();
    g_assert_cmpuint(session->next_request, ==, 6);
    g_assert_true(test_app.connections_loaded);
    g_autofree gchar *retained = log_text();
    g_assert_cmpstr(retained, ==, failure);

    const char *const args[] = {"profile", "apply", "office", "network"};
    start_action(&test_app, "A title unrelated to resource invalidation", NULL, TRUE, TRUE, G_N_ELEMENTS(args), args);
    /* Preserve the last read until the helper reports whether it changed anything. */
    g_assert_true(test_app.connections_loaded);
    g_assert_false(gtk_widget_get_sensitive(GTK_WIDGET(test_app.privacy_connection)));
    refresh_test_drain();
    g_assert_cmpuint(session->next_request, ==, 8);
    g_assert_true(test_app.connections_loaded);
    g_autofree gchar *mutation = log_text();
    g_assert_nonnull(strstr(mutation, "Fixture failed network change"));
    close_test_session();

    select_page(&test_app, "overview");
    session = open_test_session("refresh-session");
    select_page(&test_app, "office");
    refresh_test_drain();
    g_assert_cmpuint(session->next_request, ==, 1);
    g_assert_false(test_app.connections_loaded);
    close_test_session();
}

static void test_refresh_resource_metadata(void)
{
    const struct { const char *args[6]; guint count; guint expected; } cases[] = {
        {{"profile", "apply", "office"}, 3, 3U},
        {{"profile", "restore"}, 2, 3U},
        {{"profile", "apply", "office", "network"}, 4, 2U},
        {{"profile", "restore", "network"}, 3, 2U},
        {{"profile", "apply", "office", "firewall"}, 4, 1U},
        {{"profile", "restore", "firewall"}, 3, 1U},
        {{"profile", "set", "office", "network.autoconnect", "false"}, 5, 2U},
        {{"connections", "reconcile"}, 2, 2U},
        {{"connections", "reconnect", "11111111-1111-1111-1111-111111111111"}, 3, 2U},
        {{"apply", "network"}, 2, 2U}, {{"office", "network", "uuid"}, 3, 2U},
        {{"access", "revoke", "office", "g1-2-3"}, 4, 1U},
        {{"profile", "apply", "office", "services"}, 4, 0U}
    };
    for (guint i = 0; i < G_N_ELEMENTS(cases); i++)
        g_assert_cmpuint(changed_private_resources(cases[i].count, cases[i].args), ==, cases[i].expected);
}

static void test_verified_access_without_original_restore(void)
{
    select_access_profile("office");
    access_cancel_edit(NULL, &test_app);
    g_autoptr(JsonObject) root = access_fixture("office", "ready", TRUE);
    json_object_set_boolean_member(object_member(root, "recovery"), "can_restore", FALSE);
    g_assert_true(show_access(&test_app, root));
    gtk_drop_down_set_selected(test_app.access_preset, 2);
    gtk_drop_down_set_selected(test_app.access_scope, 1);
    gtk_editable_set_text(test_app.access_ports, "9003");
    gtk_editable_set_text(test_app.access_source, "172.24.0.4");
    gtk_editable_set_text(test_app.access_interface, "any");
    gtk_drop_down_set_selected(test_app.access_protocol, 0);
    gtk_drop_down_set_selected(test_app.access_duration, 3);
    update_actions(&test_app);
    g_assert_true(gtk_widget_get_sensitive(GTK_WIDGET(test_app.access_submit)));
    g_assert_false(gtk_widget_get_sensitive(GTK_WIDGET(test_app.access_restore)));
    g_autoptr(GError) error = NULL;
    g_auto(GStrv) args = access_arguments(&test_app, &error);
    g_assert_no_error(error); g_assert_nonnull(args);
    g_assert_cmpstr(args[2], ==, "office"); g_assert_cmpstr(args[3], ==, "9003");
    g_assert_cmpstr(args[4], ==, "tcp"); g_assert_cmpstr(args[5], ==, "172.24.0.4");
    g_assert_cmpstr(args[6], ==, "any"); g_assert_cmpstr(args[7], ==, "0");
}

int main(int argc, char **argv)
{
    if (argc == 3 && g_str_equal(argv[1], "--fixture"))
        return fixture(argv[2]);
    test_executable = g_canonicalize_filename(argv[0], NULL);
    g_test_init(&argc, &argv, NULL);
    adw_init();
    test_app.application = adw_application_new(OCTOSHIELD_APPLICATION_ID ".Test", G_APPLICATION_NON_UNIQUE);
    g_autoptr(GError) error = NULL;
    g_assert_true(g_application_register(G_APPLICATION(test_app.application), NULL, &error));
    activate(G_APPLICATION(test_app.application), &test_app);
    /* Tests explicitly supply each observed state. The real host cache must
     * not replace those fixtures while screenshots or async operations pump
     * the main context: a timer tick would correctly dismiss the fixture's
     * USB dialog because the runner has no corresponding connected device. */
    g_assert_cmpuint(test_app.refresh_timer, !=, 0);
    g_source_remove(test_app.refresh_timer);
    test_app.refresh_timer = 0;
    test_app.usb_automatic = TRUE;
    g_test_add_func("/ui/window/all-pages", test_window);
    g_test_add_func("/ui/window/group-text-escaping", test_group_text_escaping);
    g_test_add_func("/ui/window/accounts-panel-entry", test_accounts_entry);
    g_test_add_func("/ui/window/icons-decode-with-installed-loaders", test_icon_decoding);
    g_test_add_func("/ui/window/transparent-icons-follow-theme", test_brand_resources_and_theme);
    g_test_add_func("/ui/window/monitor-and-review", test_monitor_and_review);
    g_test_add_func("/ui/window/about-identity", test_about_identity);
    g_test_add_func("/ui/window/adaptive-large-text", test_adaptive_window);
    g_test_add_func("/ui/window/screenshots-real-pages-light-and-dark", test_page_screenshots);
    g_test_add_func("/ui/status/observed-partial-and-overrides", test_observed_status_and_overrides);
    g_test_add_func("/ui/status/incomplete-profile-reopens", test_incomplete_profile_reopens);
    g_test_add_func("/ui/status/repair-and-retired-control", test_repair_status_and_removed_control);
    g_test_add_func("/ui/status/private-activity-and-incomplete-recovery", test_recovery_activity);
    g_test_add_func("/ui/status/catalog-preserves-selection", test_profile_catalog_selection);
    g_test_add_func("/ui/status/overview-service-warning", test_overview_service_warning);
    g_test_add_func("/ui/status/device-and-update-models", test_data_models);
    g_test_add_func("/ui/status/profile-choice-freshness", test_profile_choice_freshness);
    g_test_add_func("/ui/status/large-profile-and-device-records", test_large_data_records);
    g_test_add_func("/ui/status/overview-requests-new-evidence", test_overview_requests_new_evidence);
    g_test_add_func("/ui/privacy/offline-drift-preserved-draft", test_offline_privacy_draft);
    g_test_add_func("/ui/privacy/review-pages", test_privacy_review_pages);
    g_test_add_func("/ui/privacy/runtime-review", test_privacy_runtime_review);
    g_test_add_func("/ui/privacy/review-shared", test_privacy_review_shared);
    g_test_add_func("/ui/access/guided-web-and-physical-networks", test_guided_access_and_connections);
    g_test_add_func("/ui/access/ambiguous-networks-and-unknown-privacy", test_ambiguous_network_and_privacy);
    g_test_add_func("/ui/access/changed-grants", test_network_review_groups);
    g_test_add_func("/ui/access/inline-rules-and-atomic-edit", test_access_rows_and_edit);
    g_test_add_func("/ui/access/stale-status-retains-effective-profile", test_access_profile_freshness);
    g_test_add_func("/ui/access/withdrawal-closure-unconfirmed", test_access_withdrawal_unconfirmed);
    g_test_add_func("/ui/access/recovery-readiness-and-preserved-draft", test_access_recovery_readiness_and_draft);
    g_test_add_func("/ui/diagnostics/private-data-rejection-and-queue", test_private_data_rejection_and_queue);
    g_test_add_func("/ui/diagnostics/pagination-and-ports", test_diagnostics_paging_and_plan);
    g_test_add_func("/ui/diagnostics/encryption-independent-of-profile", test_independent_encryption_and_details);
    g_test_add_func("/ui/usb/setup-and-inventory", test_usb_setup_and_inventory);
    g_test_add_func("/ui/usb/saved-unplugged", test_usb_saved_unplugged);
    g_test_add_func("/ui/usb/prompt-deduplication-and-cancel", test_usb_prompt_deduplication_and_cancel);
    g_test_add_func("/ui/usb/approval-bound-before-authentication", test_usb_approval_is_bound_before_authentication);
    g_test_add_func("/ui/usb/profile-and-remembered-decisions", test_usb_profile_and_remembered_decisions);
    g_test_add_func("/ui/session/lock-clears-private-preview", test_lock_clears_private_preview);
    g_test_add_func("/ui/session/authentication-cancel-retry", test_cancel_authentication_and_retry);
    g_test_add_func("/ui/session/local-unlocked-graphical-owner", test_login_requires_local_unlocked_graphical_owner);
    g_test_add_func("/ui/session/launch-unlock-once", test_launch_unlock_once);
    g_test_add_func("/ui/session/reuses-authenticated-transport", test_session_reuses_authenticated_transport);
    g_test_add_func("/ui/session/firewall-recovery-reuses-session-and-retains-failure", test_access_recovery_uses_session_and_retains_failure);
    g_test_add_func("/ui/refresh/alert-keeps-service", test_alert_rechecks_same_service);
    g_test_add_func("/ui/profiles/individual-fields", test_preference_fields);
    g_test_add_func("/ui/profiles/profile-copy-target", test_profile_copy_target);
    g_test_add_func("/ui/process/success-drains-both-streams", test_success);
    g_test_add_func("/ui/process/exit-without-done-fails", test_missing_done);
    g_test_add_func("/ui/process/done-with-bad-exit-fails", test_exit_mismatch);
    g_test_add_func("/ui/process/failure-change-state", test_failure_change_state);
    g_test_add_func("/ui/process/operation-outcomes", test_operation_outcomes);
    g_test_add_func("/ui/process/bounded-oversized-event", test_oversize);
    g_test_add_func("/ui/process/correlated-prompts-and-visible-review", test_confirmations);
    g_test_add_func("/ui/refresh/transient-progress-and-redacted-result", test_transient_progress_and_private_result);
    g_test_add_func("/ui/refresh/navigation-inflight-manual-failure-and-session", test_refresh_navigation_and_failures);
    g_test_add_func("/ui/refresh/resource-invalidation-metadata", test_refresh_resource_metadata);
    g_test_add_func("/ui/refresh/verified-access-without-original-restore", test_verified_access_without_original_restore);
    int result = g_test_run();
    branding_clear(&test_app);
    gtk_window_destroy(test_app.window);
    g_ptr_array_unref(test_app.operation_widgets);
    g_object_unref(test_app.application);
    g_free(test_executable);
    return result;
}
