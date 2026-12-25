/* SPDX-License-Identifier: Apache-2.0 */
#include "protocol.h"

#include <json-glib/json-glib.h>
#include <string.h>

static void parse_valid(void)
{
    OctoshieldEvent event = {0};
    GError *error = NULL;
    g_assert_true(octoshield_event_parse(
        "{\"type\":\"log\",\"text\":\"Firewall ready\"}\n", -1, &event, &error));
    g_assert_no_error(error);
    g_assert_cmpint(event.type, ==, OCTOSHIELD_EVENT_LOG);
    g_assert_cmpstr(event.text, ==, "Firewall ready");
    g_assert_null(event.code);
    g_assert_cmpuint(event.id, ==, 0);
    octoshield_event_clear(&event);

    g_assert_true(octoshield_event_parse(
        "{\"type\":\"confirm\",\"id\":1,\"text\":\"Trust this device?\",\"future\":12}\r\n",
        -1, &event, &error));
    g_assert_no_error(error);
    g_assert_cmpint(event.type, ==, OCTOSHIELD_EVENT_CONFIRM);
    g_assert_cmpstr(event.text, ==, "Trust this device?");
    g_assert_null(event.code);
    g_assert_cmpuint(event.id, ==, 1);
    octoshield_event_clear(&event);

    g_assert_true(octoshield_event_parse(
        "{\"type\":\"confirm\",\"id\":2147483647,\"text\":\"Trust this device?\"}",
        -1, &event, &error));
    g_assert_no_error(error);
    g_assert_cmpuint(event.id, ==, OCTOSHIELD_CONFIRM_MAX_ID);
    octoshield_event_clear(&event);

    g_assert_true(octoshield_event_parse(
        "{\"type\":\"done\",\"success\":true}", -1, &event, &error));
    g_assert_no_error(error);
    g_assert_cmpint(event.type, ==, OCTOSHIELD_EVENT_DONE);
    g_assert_true(event.success);
    g_assert_false(event.change_started_known);
    g_assert_null(event.text);
    g_assert_cmpuint(event.id, ==, 0);
    octoshield_event_clear(&event);

    g_assert_true(octoshield_event_parse(
        "{\"type\":\"done\",\"success\":false}", -1, &event, &error));
    g_assert_no_error(error);
    g_assert_false(event.success);
    g_assert_false(event.change_started_known);
    octoshield_event_clear(&event);

    g_assert_true(octoshield_event_parse(
        "{\"type\":\"done\",\"success\":false,\"change_started\":false}", -1, &event, &error));
    g_assert_no_error(error);
    g_assert_false(event.success);
    g_assert_true(event.change_started_known);
    g_assert_false(event.change_started);
    octoshield_event_clear(&event);
    g_assert_false(event.change_started_known);

    g_assert_true(octoshield_event_parse(
        "{\"type\":\"done\",\"success\":false,\"change_started\":true}", -1, &event, &error));
    g_assert_no_error(error);
    g_assert_false(event.success);
    g_assert_true(event.change_started_known);
    g_assert_true(event.change_started);
    octoshield_event_clear(&event);
    octoshield_event_clear(&event);
    octoshield_event_clear(NULL);
}

static void parse_codes(void)
{
    static const gchar *const codes[] = {"usb_include", "usb_identify", "error", "profile_saved", "usb_setup",
        "failed_firewall", "failed_usb", "failed_network", "failed_services", "failed_monitor"};
    OctoshieldEvent event = {0};
    for (guint i = 0; i < G_N_ELEMENTS(codes); i++) {
        g_autofree gchar *line = g_strdup_printf(
            "{\"type\":\"%s\",\"code\":\"%s\",\"id\":1,\"text\":\"Translated text\"}",
            i < 2 ? "confirm" : "log", codes[i]);
        g_assert_true(octoshield_event_parse(line, -1, &event, NULL));
        g_assert_cmpstr(event.code, ==, codes[i]);
        octoshield_event_clear(&event);
        g_assert_null(event.code);
    }
}

static void parse_invalid(void)
{
    static const gchar *const invalid[] = {
        "", " ", "null", "true", "[]", "42", "\"log\"", "{}",
        "{\"type\":null}", "{\"type\":false}", "{\"type\":1}",
        "{\"type\":[]}", "{\"type\":{}}", "{\"type\":\"unknown\"}",
        "{\"type\":\"log\"}", "{\"type\":\"log\",\"text\":null}",
        "{\"type\":\"log\",\"text\":12}", "{\"type\":\"log\",\"text\":true}",
        "{\"type\":\"log\",\"text\":[]}", "{\"type\":\"log\",\"text\":{}}",
        "{\"type\":\"log\",\"text\":\"x\",\"code\":null}",
        "{\"type\":\"log\",\"text\":\"x\",\"code\":\"usb_include\"}",
        "{\"type\":\"log\",\"text\":\"x\",\"code\":\"other\"}",
        "{\"type\":\"log\",\"text\":\"x\",\"code\":\"failed_rogue\"}",
        "{\"type\":\"confirm\",\"text\":\"x\",\"id\":1,\"code\":42}",
        "{\"type\":\"confirm\",\"text\":\"x\",\"id\":1,\"code\":\"profile_saved\"}",
        "{\"type\":\"confirm\",\"text\":\"x\",\"id\":1,\"code\":\"approve\"}",
        "{\"type\":\"data\",\"text\":\"{}\",\"code\":\"error\"}",
        "{\"type\":\"done\",\"success\":true,\"code\":\"profile_saved\"}",
        "{\"type\":\"confirm\"}", "{\"type\":\"confirm\",\"text\":false}",
        "{\"type\":\"confirm\",\"text\":\"Trust?\"}",
        "{\"type\":\"confirm\",\"id\":0,\"text\":\"Trust?\"}",
        "{\"type\":\"confirm\",\"id\":-1,\"text\":\"Trust?\"}",
        "{\"type\":\"confirm\",\"id\":1.5,\"text\":\"Trust?\"}",
        "{\"type\":\"confirm\",\"id\":1.0,\"text\":\"Trust?\"}",
        "{\"type\":\"confirm\",\"id\":1e0,\"text\":\"Trust?\"}",
        "{\"type\":\"confirm\",\"id\":\"1\",\"text\":\"Trust?\"}",
        "{\"type\":\"confirm\",\"id\":true,\"text\":\"Trust?\"}",
        "{\"type\":\"confirm\",\"id\":null,\"text\":\"Trust?\"}",
        "{\"type\":\"confirm\",\"id\":[],\"text\":\"Trust?\"}",
        "{\"type\":\"confirm\",\"id\":{},\"text\":\"Trust?\"}",
        "{\"type\":\"confirm\",\"id\":2147483648,\"text\":\"Trust?\"}",
        "{\"type\":\"confirm\",\"id\":4294967296,\"text\":\"Trust?\"}",
        "{\"type\":\"confirm\",\"id\":18446744073709551617,\"text\":\"Trust?\"}",
        "{\"type\":\"confirm\",\"id\":-18446744073709551617,\"text\":\"Trust?\"}",
        "{\"type\":\"done\"}", "{\"type\":\"done\",\"success\":\"true\"}",
        "{\"type\":\"done\",\"success\":1}",
        "{\"type\":\"done\",\"success\":null}",
        "{\"type\":\"done\",\"success\":[]}",
        "{\"type\":\"done\",\"success\":{}}",
        "{\"type\":\"done\",\"success\":false,\"change_started\":\"false\"}",
        "{\"type\":\"done\",\"success\":false,\"change_started\":0}",
        "{\"type\":\"done\",\"success\":false,\"change_started\":1.0}",
        "{\"type\":\"done\",\"success\":false,\"change_started\":null}",
        "{\"type\":\"done\",\"success\":false,\"change_started\":[]}",
        "{\"type\":\"done\",\"success\":false,\"change_started\":{}}",
        "{\"type\":\"done\",\"success\":true",
        "{\"type\":\"log\",\"text\":\"a\"}\n{\"type\":\"done\",\"success\":true}",
        "{\"type\":\"log\",\"text\":\"a\"}\n\n",
        "{\"type\":\"log\",\"text\":\"a\"}\r",
        "{\n\"type\":\"done\",\"success\":true}",
        "{\"type\":\"log\",\"text\":\"before\\u0000after\"}",
        "{\"type\":\"log\",\"text\":\"bad\xff\"}",
        "var event = {\"type\":\"done\",\"success\":true};",
        "{/*comment*/\"type\":\"done\",\"success\":true}",
        "{'type':'done','success':true}",
        "{type:\"done\",success:true}",
        "{\"type\":\"done\",\"success\":true,}", NULL
    };
    for (gsize index = 0; invalid[index] != NULL; index++) {
        OctoshieldEvent event = {0};
        GError *error = NULL;
        g_test_message("Reject record %zu", index);
        g_assert_false(octoshield_event_parse(invalid[index], -1, &event, &error));
        g_assert_error(error, OCTOSHIELD_PROTOCOL_ERROR,
                       OCTOSHIELD_PROTOCOL_ERROR_INVALID_EVENT);
        g_assert_null(event.text);
        g_clear_error(&error);
    }
    OctoshieldEvent event = {0};
    g_assert_false(octoshield_event_parse(NULL, 0, &event, NULL));
    g_assert_false(octoshield_event_parse("{}", -2, &event, NULL));
    g_assert_false(octoshield_event_parse("{}", -1, NULL, NULL));
    const gchar binary[] = "{\"type\":\"done\",\"success\":true}\0hidden";
    g_assert_false(octoshield_event_parse(binary, sizeof(binary) - 1, &event, NULL));

    GString *nested = g_string_new("{\"type\":\"log\",\"text\":\"hello\",\"extra\":");
    for (guint index = 0; index < 32; index++) g_string_append_c(nested, '[');
    g_string_append(nested, "true");
    for (guint index = 0; index < 32; index++) g_string_append_c(nested, ']');
    g_string_append_c(nested, '}');
    g_assert_false(octoshield_event_parse(nested->str, (gssize)nested->len, &event, NULL));
    g_string_free(nested, TRUE);
}

static void parse_sanitize(void)
{
    OctoshieldEvent event = {0};
    GError *error = NULL;
    g_assert_true(octoshield_event_parse(
        "{\"type\":\"log\",\"text\":\"<b>USB</b>\\u001b[31m\\n\\t\\r\\u007f\\u0085\\u202e\\u2028é\\\\u0000\"}",
        -1, &event, &error));
    g_assert_no_error(error);
    g_assert_cmpstr(event.text, ==, "<b>USB</b> [31m\n\t     é\\u0000");
    g_assert_true(g_utf8_validate(event.text, -1, NULL));
    octoshield_event_clear(&event);

    gchar *safe = octoshield_text_sanitize("prefix\xff\x1b\n\tsuffix", -1);
    g_assert_cmpstr(safe, ==, "prefix\xef\xbf\xbd \n\tsuffix");
    g_free(safe);
    safe = octoshield_text_sanitize("visible HIDDEN", 7);
    g_assert_cmpstr(safe, ==, "visible");
    g_free(safe);
    safe = octoshield_text_sanitize(NULL, -1);
    g_assert_cmpstr(safe, ==, "");
    g_free(safe);
    safe = octoshield_text_sanitize("ignored", -2);
    g_assert_cmpstr(safe, ==, "");
    g_free(safe);
}

static void parse_length(void)
{
    const gchar *prefix = "{\"type\":\"log\",\"text\":\"";
    const gchar *suffix = "\"}";
    gsize text_size = OCTOSHIELD_EVENT_MAX_BYTES - strlen(prefix) - strlen(suffix);
    GString *record = g_string_sized_new(OCTOSHIELD_EVENT_MAX_BYTES + 2);
    g_string_append(record, prefix);
    for (gsize index = 0; index < text_size; index++) g_string_append_c(record, 'a');
    g_string_append(record, suffix);
    OctoshieldEvent event = {0};
    GError *error = NULL;
    g_assert_cmpuint(record->len, ==, OCTOSHIELD_EVENT_MAX_BYTES);
    g_assert_true(octoshield_event_parse(record->str, (gssize)record->len, &event, &error));
    g_assert_no_error(error);
    g_assert_cmpuint(strlen(event.text), ==, text_size);
    octoshield_event_clear(&event);
    g_string_append_c(record, ' ');
    g_assert_false(octoshield_event_parse(record->str, -1, &event, &error));
    g_assert_error(error, OCTOSHIELD_PROTOCOL_ERROR, OCTOSHIELD_PROTOCOL_ERROR_TOO_LARGE);
    g_clear_error(&error);
    g_assert_false(octoshield_event_parse(record->str, (gssize)record->len, &event, &error));
    g_assert_error(error, OCTOSHIELD_PROTOCOL_ERROR, OCTOSHIELD_PROTOCOL_ERROR_TOO_LARGE);
    g_clear_error(&error);
    g_string_free(record, TRUE);
}

static void parse_data(void)
{
    /* Structured JSON must retain its original bytes. Display sanitization is
     * applied after extracting labels, never to paths or other identifiers. */
    g_autofree gchar *padding = g_strnfill(8192, 'x');
    g_autofree gchar *document = g_strdup_printf(
        "{\"kind\":\"access\",\"name\":\"<b>name</b>\342\200\256\",\"escaped\":\"\\r\\t\\u001b\",\"padding\":\"%s\"}", padding);
    g_autoptr(JsonObject) object = json_object_new();
    json_object_set_string_member(object, "type", "data");
    json_object_set_string_member(object, "text", document);
    g_autoptr(JsonNode) node = json_node_new(JSON_NODE_OBJECT);
    json_node_set_object(node, object);
    g_autofree gchar *record = json_to_string(node, FALSE);
    OctoshieldEvent event = {0};
    GError *error = NULL;
    g_assert_true(octoshield_event_parse(record, -1, &event, &error));
    g_assert_no_error(error);
    g_assert_cmpint(event.type, ==, OCTOSHIELD_EVENT_DATA);
    g_assert_cmpuint(strlen(event.text), >, 4096);
    g_assert_cmpstr(event.text, ==, document);
    g_assert_cmpuint(event.id, ==, 0);
    g_assert_false(event.change_started_known);
    octoshield_event_clear(&event);

    const gchar *invalid[] = {
        "{\"type\":\"data\"}", "{\"type\":\"data\",\"text\":null}",
        "{\"type\":\"data\",\"text\":{}}", "{\"type\":\"data\",\"text\":[]}",
        "{\"type\":\"data\",\"text\":true}", "{\"type\":\"data\",\"text\":123}",
        "{\"type\":\"data\",\"text\":\"hidden\\u0000tail\"}"
    };
    for (guint i = 0; i < G_N_ELEMENTS(invalid); i++) {
        g_assert_false(octoshield_event_parse(invalid[i], -1, &event, &error));
        g_assert_error(error, OCTOSHIELD_PROTOCOL_ERROR, OCTOSHIELD_PROTOCOL_ERROR_INVALID_EVENT);
        g_assert_null(event.text);
        g_clear_error(&error);
    }
}

static void assert_action(gboolean privileged, const gchar *const *args)
{
    gsize argc = g_strv_length((gchar **)args);
    GError *error = NULL;
    GStrv argv = octoshield_action_argv(privileged, argc, args, &error);
    g_assert_no_error(error);
    g_assert_nonnull(argv);
    g_assert_cmpuint(g_strv_length(argv), ==, argc + 2);
    g_assert_cmpstr(argv[0], ==, privileged ? "/usr/bin/pkexec" : "/usr/bin/octoshield");
    g_assert_cmpstr(argv[1], ==, privileged ? "/usr/libexec/octoshield-helper" : "user-api");
    for (gsize index = 0; index < argc; index++) {
        g_assert_cmpstr(argv[index + 2], ==, args[index]);
        g_assert_true(argv[index + 2] != args[index]);
    }
    g_assert_null(argv[argc + 2]);
    g_strfreev(argv);
}

static void action_privileged(void)
{
    static const gchar *const actions[][5] = {
        {"apply", "firewall", NULL}, {"apply", "network", NULL},
        {"apply", "services", NULL}, {"repair", NULL},
        {"apply", "updates", NULL}, {"apply", "apparmor", NULL},
        {"apply", "usb", NULL}, {"apply", "monitor", NULL},
        {"usb", "list", NULL}, {"usb", "allow", "1", NULL},
        {"usb", "allow", "4294967294", "--permanent", NULL},
        {"usb", "block", "12345", NULL},
        {"office", "firewall", "1", "192.168.1.0/24", NULL},
        {"office", "firewall", "65535", "255.255.255.255/32", NULL},
        {"office", "firewall", "443", "0.0.0.0/1", NULL},
        {"office", "network", "01234567-89AB-cdef-0123-456789abcdef", NULL},
        {"office", "service", "ssh.service", NULL},
        {"office", "service", "avahi-daemon.service", NULL},
        {"office", "service", "bluetooth.service", NULL},
        {"office", "service", "cups.service", NULL},
        {"status", NULL}, {"backups", NULL},
        {"backup-show", "20261012T114118Z-1", NULL},
        {"backup-show", "20261012T114118Z-12345678901234567890123", NULL},
        {"monitor", "status", NULL}, {"monitor", "logs", NULL},
        {"monitor", "disable", NULL}
    };
    for (gsize index = 0; index < G_N_ELEMENTS(actions); index++) {
        assert_action(TRUE, actions[index]);
    }
}

static void action_user(void)
{
    static const gchar *const actions[][3] = {
        {"desktop", "apply", NULL}, {"desktop", "restore", NULL},
        {"desktop", "status", NULL}, {"monitor", "enable-desktop", NULL},
        {"monitor", "disable-desktop", NULL}, {"monitor", "status", NULL},
        {"recovery", NULL}
    };
    for (gsize index = 0; index < G_N_ELEMENTS(actions); index++) {
        assert_action(FALSE, actions[index]);
    }
}

static void reject_action(gboolean privileged, gsize argc, const gchar *const *args)
{
    GError *error = NULL;
    g_assert_null(octoshield_action_argv(privileged, argc, args, &error));
    g_assert_error(error, OCTOSHIELD_PROTOCOL_ERROR,
                   OCTOSHIELD_PROTOCOL_ERROR_INVALID_ACTION);
    g_clear_error(&error);
}

static void action_reject(void)
{
    static const gchar *const actions[][6] = {
        {"sh", "-c", "id", NULL}, {"/bin/sh", NULL},
        {"apply", NULL}, {"apply", "all", NULL}, {"apply", "firewall;id", NULL},
        {"apply", "sudo", NULL}, {"repair", "sudo", NULL},
        {"repair", "--force", NULL}, {"repair", "/etc/sudoers", NULL},
        {"apply", "firewall", "--force", NULL},
        {"usb", NULL}, {"usb", "allow", NULL}, {"usb", "allow", "0", NULL},
        {"usb", "allow", "01", NULL}, {"usb", "allow", "4294967295", NULL},
        {"usb", "allow", "99999999999999999999999999999999999", NULL},
        {"usb", "allow", "-1", NULL}, {"usb", "allow", "+1", NULL},
        {"usb", "allow", "1;id", NULL}, {"usb", "allow", "$(id)", NULL},
        {"usb", "allow", "1\n2", NULL}, {"usb", "allow", "*", NULL},
        {"usb", "allow", "1", "--all", NULL},
        {"usb", "block", "1", "--permanent", NULL},
        {"usb", "list", "1", NULL}, {"usb", "reject", "1", NULL},
        {"office", "firewall", "0", "192.168.1.0/24", NULL},
        {"office", "firewall", "65536", "192.168.1.0/24", NULL},
        {"office", "firewall", "080", "192.168.1.0/24", NULL},
        {"office", "firewall", "80/tcp", "192.168.1.0/24", NULL},
        {"office", "firewall", "80", "0.0.0.0/0", NULL},
        {"office", "firewall", "80", "192.168.1.0/33", NULL},
        {"office", "firewall", "80", "192.168.1.0/024", NULL},
        {"office", "firewall", "80", "192.168.1.0/-1", NULL},
        {"office", "firewall", "80", "256.168.1.0/24", NULL},
        {"office", "firewall", "80", "192.168.01.0/24", NULL},
        {"office", "firewall", "80", "192.168.1.0/24/1", NULL},
        {"office", "firewall", "80", "192.168.1.0", NULL},
        {"office", "firewall", "80", "::1/32", NULL},
        {"office", "firewall", "80", "127.1/32", NULL},
        {"office", "firewall", "80", "office.example/24", NULL},
        {"office", "firewall", "80", "192.168.1.0/24;id", NULL},
        {"office", "network", "01234567-89ab-cdef-0123-456789abcdeg", NULL},
        {"office", "network", "$(nmcli)", NULL},
        {"office", "service", "sshd.service", NULL},
        {"office", "service", "cups.socket", NULL},
        {"office", "service", "--all", NULL},
        {"office", "service", "ssh.service;id", NULL},
        {"backup-show", "../../etc/shadow", NULL},
        {"backup-show", "20261012T114118Z-0", NULL},
        {"backup-show", "20261012T114118Z-01", NULL},
        {"backup-show", "20261012T114118Z-1.log", NULL},
        {"backup-show", "20261012T114118Z-123456789012345678901234", NULL},
        {"backup-show", "20261012T114118Z-1\n", NULL},
        {"monitor", "enable-desktop", NULL}, {"monitor", "enable", NULL},
        {"status", "extra", NULL}, {"backups", "extra", NULL},
        {"desktop", "apply", NULL}, {"recovery", NULL}
    };
    for (gsize index = 0; index < G_N_ELEMENTS(actions); index++) {
        g_test_message("Reject action %zu", index);
        reject_action(TRUE, g_strv_length((gchar **)actions[index]), actions[index]);
    }
    const gchar *const apply[] = {"apply", "firewall"};
    reject_action(FALSE, 2, apply);
    const gchar *const desktop[] = {"desktop", "apply", "--force"};
    reject_action(FALSE, 3, desktop);
    const gchar *const monitor[] = {"monitor", "disable"};
    reject_action(FALSE, 2, monitor);
    const gchar *const repair[] = {"repair"};
    reject_action(FALSE, 1, repair);
    const gchar *const missing[] = {"apply", NULL};
    reject_action(TRUE, 2, missing);
    reject_action(TRUE, 0, apply);
    reject_action(TRUE, G_MAXSIZE, apply);
    reject_action(TRUE, 1, NULL);
    gchar *long_arg = g_strnfill(129, 'a');
    const gchar *const oversized[] = {"apply", long_arg};
    reject_action(TRUE, 2, oversized);
    g_free(long_arg);
}

static void action_profiles(void)
{
    static const gchar *const valid[][9] = {
        {"profile", "list", NULL}, {"profile", "show", "office", NULL},
        {"profile", "create", "client-visit", "conference", NULL},
        {"profile", "create", "travel", "office", "preferences", NULL},
        {"profile", "save", "travel", "true,false,baseline,baseline,disabled,disabled,disabled,disabled,true",
         "false,false,disabled,baseline,disabled,disabled,disabled,disabled,true", NULL},
        {"usb", "saved", NULL},
        {"profile", "delete", "client-visit", NULL},
        {"profile", "apply", "conference", NULL},
        {"profile", "apply", "office", "usb", NULL},
        {"profile", "restore", NULL}, {"profile", "restore", "network", NULL},
        {"profile", "set", "home", "services.printing", "baseline", NULL},
        {"profile", "set", "home", "services.printing", "enabled", NULL},
        {"profile", "set", "office", "services.printing", "enabled", "baseline", NULL},
        {"profile", "set", "office", "monitor.enabled", "true", NULL},
        {"profile", "rule-add", "office", "443", "tcp", "192.168.1.0/24", "wlan0", "60", NULL},
        {"profile", "rule-add", "conference", "88", "udp", "2001:db8::/64", "enp3s0", "10080", NULL},
        {"profile", "rule-add", "home", "443", "tcp", "any", "any", "0", NULL},
        {"profile", "rule-remove", "home", "r1791830500-1234-456", NULL},
        {"usb", "devices", NULL}, {"usb", "forget", "123", NULL},
        {"usb", "enroll", "office", NULL}
    };
    for (gsize i = 0; i < G_N_ELEMENTS(valid); i++) assert_action(TRUE, valid[i]);
    const char *updates[] = {"updates", "check", NULL};
    assert_action(FALSE, updates);
}

static void action_profiles_reject(void)
{
    static const gchar *const invalid[][9] = {
        {"profile", "create", "legacy", "office", NULL},
        {"profile", "create", "travel", "office", "all", NULL},
        {"profile", "save", "travel", "true,true", "false,true", NULL},
        {"profile", "save", "travel", "true,false,baseline,baseline,disabled,disabled,disabled,disabled,true",
         "true,false,baseline,baseline,disabled,disabled,disabled,disabled,yes", NULL},
        {"profile", "create", "travel", "legacy", NULL},
        {"profile", "delete", "office", NULL},
        {"profile", "delete", "legacy", NULL},
        {"profile", "apply", "unmanaged", NULL},
        {"profile", "apply", "../../etc", NULL},
        {"profile", "apply", "office", "shell", NULL},
        {"profile", "set", "office", "services.printing", "true", NULL},
        {"profile", "set", "office", "services.printing", "enabled", "false", NULL},
        {"profile", "set", "office", "usb.enabled", "baseline", NULL},
        {"profile", "set", "office", "command", "true", NULL},
        {"profile", "rule-add", "office", "0", "tcp", "any", "any", "0", NULL},
        {"profile", "rule-add", "office", "443", "icmp", "any", "any", "0", NULL},
        {"profile", "rule-add", "office", "443", "tcp", "1.2.3.999/24", "any", "0", NULL},
        {"profile", "rule-add", "office", "443", "tcp", "any", "--help", "0", NULL},
        {"profile", "rule-add", "office", "443", "tcp", "any", "any", "10081", NULL},
        {"profile", "rule-remove", "office", "$(id)", NULL},
        {"usb", "enroll", "office;id", NULL}
    };
    for (gsize i = 0; i < G_N_ELEMENTS(invalid); i++)
        reject_action(TRUE, g_strv_length((gchar **)invalid[i]), invalid[i]);
}

static void action_usb_bound(void)
{
    const gchar *token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const gchar *forget[] = {"usb", "forget-saved", token, "office", NULL};
    assert_action(TRUE, forget);
    reject_action(FALSE, 4, forget);
    forget[2] = "123";
    reject_action(TRUE, 4, forget);
    const gchar *args[] = {"usb", "approve", "7", token, "office", "once", NULL};
    assert_action(TRUE, args);
    args[5] = "profile"; assert_action(TRUE, args);
    args[1] = "revoke"; args[5] = "block"; assert_action(TRUE, args);
    args[5] = "forget"; assert_action(TRUE, args);
    args[5] = "once"; reject_action(TRUE, 6, args);
    args[1] = "approve"; args[3] = "bad"; reject_action(TRUE, 6, args);
    args[3] = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
    reject_action(TRUE, 6, args);
    args[3] = token; args[4] = "unmanaged"; reject_action(TRUE, 6, args);
    args[4] = "office"; args[2] = "4294967295"; reject_action(TRUE, 6, args);
    args[2] = "7"; reject_action(TRUE, 5, args);
    reject_action(FALSE, 6, args);
}

static void action_guided_access(void)
{
    static const gchar *const valid[][10] = {
        {"access", "list", NULL}, {"access", "list", "home", NULL},
        {"access", "recover", "office", NULL}, {"access", "restore", NULL},
        {"access", "reconcile", "home", NULL},
        {"access", "allow", "home", "80,443", "tcp", "192.168.1.0/24", "wlan0", "60", NULL},
        {"access", "update", "home", "g1-2-3", "80,443", "tcp", "2001:db8::/64", "eth0", "10080", NULL},
        {"access", "update", "office", "r1-2-3", "22", "tcp", "any", "any", "0", NULL},
        {"access", "update", "home", "g1-2-3", "80,443", "udp", "any", "any", "keep", NULL},
        {"access", "allow", "home", "80,443", "tcp", "192.168.1.0/24", "wlan0@11111111-2222-3333-4444-555555555555", "60+disconnect", NULL},
        {"access", "revoke", "home", "g1-2-3", NULL},
        {"connections", "list", NULL},
        {"connections", "reconcile", NULL},
        {"connections", "set", "11111111-2222-3333-4444-555555555555", "autoconnect", "true", NULL},
        {"connections", "set", "11111111-2222-3333-4444-555555555555", "discovery", "false", NULL},
        {"connections", "set", "11111111-2222-3333-4444-555555555555", "mac", "stable", NULL},
        {"connections", "set", "11111111-2222-3333-4444-555555555555", "mac", "permanent", NULL},
        {"connections", "reconnect", "11111111-2222-3333-4444-555555555555", NULL},
        {"diagnostics", "show", "disk_encryption", NULL},
        {"diagnostics", "show", "containers", NULL},
        {"diagnostics", "show", "forwarding", NULL},
        {"diagnostics", "show", "network", NULL}
    };
    for (guint i = 0; i < G_N_ELEMENTS(valid); i++) {
        assert_action(TRUE, valid[i]);
        reject_action(FALSE, g_strv_length((gchar **)valid[i]), valid[i]);
    }
    const gchar *token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const gchar *unit[] = {"diagnostics", "show", "services", "0", token, NULL};
    assert_action(TRUE, unit);
    reject_action(FALSE, 5, unit);
    const gchar *plan[] = {"containers", "plan", token, NULL};
    const gchar *localize[] = {"containers", "localize", token, token, NULL};
    assert_action(FALSE, plan);
    assert_action(FALSE, localize);
    reject_action(TRUE, 3, plan);
    reject_action(TRUE, 4, localize);
}

static void action_guided_reject(void)
{
    static const gchar *const invalid[][11] = {
        {"access", "recover", NULL}, {"access", "recover", "unmanaged", NULL},
        {"access", "recover", "office", "extra", NULL},
        {"access", "restore", "office", NULL}, {"access", "reconcile", NULL},
        {"access", "reconcile", "$(id)", NULL}, {"access", "reconcile", "home", "extra", NULL},
        {"access", "allow", "unmanaged", "80", "tcp", "any", "any", "0", NULL},
        {"access", "allow", "home", "", "tcp", "any", "any", "0", NULL},
        {"access", "update", "home", "g1-2-3", "", "tcp", "any", "any", "keep", NULL},
        {"access", "allow", "home", "80,443", "tcp", "any", "any", "keep", NULL},
        {"access", "allow", "home", "80,443", "tcp", "192.168.1.0/24", "wlan0@11111111-2222-3333-4444-555555555555", "0+disconnect", NULL},
        {"access", "allow", "home", "80,80", "tcp", "any", "any", "0", NULL},
        {"access", "allow", "home", "80,", "tcp", "any", "any", "0", NULL},
        {"access", "allow", "home", "80;id", "tcp", "any", "any", "0", NULL},
        {"access", "allow", "home", "65536", "tcp", "any", "any", "0", NULL},
        {"access", "allow", "home", "80", "icmp", "any", "any", "0", NULL},
        {"access", "allow", "home", "80", "tcp", "1.2.3.999/24", "any", "0", NULL},
        {"access", "allow", "home", "80", "tcp", "any", "$(id)", "0", NULL},
        {"access", "allow", "home", "80", "tcp", "any", "any", "10081", NULL},
        {"access", "update", "home", "g1-2-3", "80", "tcp", "any", "any", "0", "extra", NULL},
        {"access", "revoke", "home", "../rules", NULL},
        {"access", "revoke", "home", "g1-2-123456", NULL},
        {"connections", "reconnect", "$(nmcli)", NULL},
        {"connections", "reconcile", "extra", NULL},
        {"connections", "set", "11111111-2222-3333-4444-555555555555", "mac", "true", NULL},
        {"connections", "set", "11111111-2222-3333-4444-555555555555", "discovery", "yes", NULL},
        {"connections", "set", "11111111-2222-3333-4444-555555555555", "command", "true", NULL},
        {"diagnostics", "show", "../../etc/shadow", NULL},
        {"diagnostics", "apply", "network", NULL}
    };
    for (guint i = 0; i < G_N_ELEMENTS(invalid); i++)
        reject_action(TRUE, g_strv_length((gchar **)invalid[i]), invalid[i]);

    GString *ports = g_string_new(NULL);
    for (guint i = 10000; i < 10032; i++) {
        if (ports->len != 0) g_string_append_c(ports, ',');
        g_string_append_printf(ports, "%u", i);
    }
    g_assert_cmpuint(ports->len, ==, 191);
    const gchar *args[] = {"access", "update", "home", "g1-2-3", ports->str, "tcp", "any", "any", "0", NULL};
    assert_action(TRUE, args);
    g_string_append_c(ports, ',');
    args[4] = ports->str;
    reject_action(TRUE, 9, args);
    g_string_truncate(ports, 0);
    for (guint i = 1; i <= 33; i++) {
        if (ports->len != 0) g_string_append_c(ports, ',');
        g_string_append_printf(ports, "%u", i);
    }
    g_assert_cmpuint(ports->len, <, 191);
    args[4] = ports->str;
    reject_action(TRUE, 9, args);
    g_string_free(ports, TRUE);

    const gchar *token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const gchar *bad_container[] = {"containers", "localize", token, "bad", NULL};
    reject_action(FALSE, 4, bad_container);
    g_autofree gchar *trailing = g_strconcat(token, "\n", NULL);
    bad_container[3] = trailing;
    reject_action(FALSE, 4, bad_container);
    bad_container[1] = "plan"; bad_container[2] = "--help";
    reject_action(FALSE, 3, bad_container);
    bad_container[2] = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
    reject_action(FALSE, 3, bad_container);
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    g_test_add_func("/ui/protocol/valid", parse_valid);
    g_test_add_func("/ui/protocol/codes", parse_codes);
    g_test_add_func("/ui/protocol/invalid", parse_invalid);
    g_test_add_func("/ui/protocol/sanitize", parse_sanitize);
    g_test_add_func("/ui/protocol/length", parse_length);
    g_test_add_func("/ui/protocol/data", parse_data);
    g_test_add_func("/ui/action/privileged", action_privileged);
    g_test_add_func("/ui/action/user", action_user);
    g_test_add_func("/ui/action/reject", action_reject);
    g_test_add_func("/ui/action/profiles-and-updates", action_profiles);
    g_test_add_func("/ui/action/profiles-reject", action_profiles_reject);
    g_test_add_func("/ui/action/usb-bound", action_usb_bound);
    g_test_add_func("/ui/action/guided-access", action_guided_access);
    g_test_add_func("/ui/action/guided-reject", action_guided_reject);
    return g_test_run();
}
