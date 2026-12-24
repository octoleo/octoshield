/* SPDX-License-Identifier: Apache-2.0 */
/* OctoShield's unprivileged GNOME frontend. Privilege and policy stay in the
 * allowlisted helper; this process renders plain text and exchanges decisions. */
/* Keep API/deprecation checks anchored to the supported Ubuntu 24.04 baseline
 * when compiling the same source with newer Ubuntu desktop libraries. */
#define _GNU_SOURCE
#define ADW_VERSION_MIN_REQUIRED ADW_VERSION_1_4
#define ADW_VERSION_MAX_ALLOWED ADW_VERSION_1_5
#define GDK_VERSION_MIN_REQUIRED GDK_VERSION_4_12
#define GDK_VERSION_MAX_ALLOWED GDK_VERSION_4_14
#include "protocol.h"

/* GTK's installed cleanup macros include an extra file-scope semicolon on
 * some distro releases. Keep project code pedantic without diagnosing that
 * external-header implementation detail. */
#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wpedantic"
#endif
#include <adwaita.h>
#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
#include <gio/gio.h>
#include <json-glib/json-glib.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_PROTOCOL_LINE (64U * 1024U)
#define MAX_LOG_CHARACTERS 180000
#define MAX_REVIEW_BYTES (256U * 1024U)
#define PRIVATE_INSPECTION_MAX_AGE (30 * G_TIME_SPAN_SECOND)
/* Inspection identifiers double as bits in the existing refresh queue.
 * Display labels may change without affecting dispatch or reply handling. */
typedef enum {
    NO_INSPECTION = 0,
    ACCESS_INSPECTION = 1U,
    CONNECTIONS_INSPECTION = 2U,
    DIAGNOSTICS_INSPECTION = 4U,
    PROFILE_INSPECTION = 8U,
    USB_SAVED_INSPECTION = 16U,
    ACTIVITY_INSPECTION = 32U,
    USB_DEVICES_INSPECTION = 64U,
    RELEASE_INSPECTION = 128U,
    CONTAINER_PLAN_INSPECTION = 256U
} Inspection;
#define OCTOSHIELD_APPLICATION_ID "io.vdm.OctoShield"
#define BRAND_RESOURCE_DARK "/io/vdm/OctoShield/branding/OctoShield-dark.png"
#define BRAND_RESOURCE_LIGHT "/io/vdm/OctoShield/branding/OctoShield-light.png"

#ifndef OCTOSHIELD_VERSION
#define OCTOSHIELD_VERSION "1.4.0"
#endif

typedef struct App App;
typedef struct Operation Operation;
typedef struct UsbDevice UsbDevice;
typedef struct Session Session;

/* A fixed-size native image container controls layout without creating resized
 * bitmap assets. GtkPicture scales the original embedded PNG for the display. */
typedef struct {
    GtkWidget parent_instance;
    GtkWidget *picture;
    int width;
    int height;
} OctoshieldBrand;

typedef GtkWidgetClass OctoshieldBrandClass;
G_DEFINE_TYPE(OctoshieldBrand, octoshield_brand, GTK_TYPE_WIDGET)

static void octoshield_brand_measure(GtkWidget *widget, GtkOrientation orientation,
                                     int for_size, int *minimum, int *natural,
                                     int *minimum_baseline, int *natural_baseline)
{
    (void)for_size;
    OctoshieldBrand *brand = (OctoshieldBrand *)widget;
    *minimum = *natural = orientation == GTK_ORIENTATION_HORIZONTAL ? brand->width : brand->height;
    *minimum_baseline = *natural_baseline = -1;
}

static void octoshield_brand_size_allocate(GtkWidget *widget, int width, int height, int baseline)
{
    OctoshieldBrand *brand = (OctoshieldBrand *)widget;
    gtk_widget_allocate(brand->picture, width, height, baseline, NULL);
}

static void octoshield_brand_snapshot(GtkWidget *widget, GtkSnapshot *snapshot)
{
    OctoshieldBrand *brand = (OctoshieldBrand *)widget;
    /* The original PNGs are opaque. Clip the scaled picture to the outside
     * shield contour, keeping the contrasting border in both themes. */
    float width = gtk_widget_get_width(widget), height = gtk_widget_get_height(widget);
    if (width < 1 || height < 1) return;
    float scale = MIN(width / 830.f, height / 948.f);
    graphene_rect_t bounds = GRAPHENE_RECT_INIT(0, 0, width, height);
    gtk_snapshot_push_mask(snapshot, GSK_MASK_MODE_ALPHA);
    cairo_t *mask = gtk_snapshot_append_cairo(snapshot, &bounds);
    cairo_translate(mask, (width - 830 * scale) / 2, (height - 948 * scale) / 2);
    cairo_scale(mask, scale, scale);
    cairo_move_to(mask, 415, 49);
    cairo_line_to(mask, 755, 165);
    cairo_line_to(mask, 755, 427);
    cairo_curve_to(mask, 755, 625, 655, 747, 415, 877);
    cairo_curve_to(mask, 175, 747, 75, 625, 75, 427);
    cairo_line_to(mask, 75, 165);
    cairo_close_path(mask);
    cairo_fill(mask);
    cairo_destroy(mask);
    gtk_snapshot_pop(snapshot);
    gtk_widget_snapshot_child(widget, brand->picture, snapshot);
    gtk_snapshot_pop(snapshot);
}

static void octoshield_brand_dispose(GObject *object)
{
    OctoshieldBrand *brand = (OctoshieldBrand *)object;
    g_clear_pointer(&brand->picture, gtk_widget_unparent);
    G_OBJECT_CLASS(octoshield_brand_parent_class)->dispose(object);
}

static void octoshield_brand_class_init(OctoshieldBrandClass *class)
{
    GtkWidgetClass *widget_class = GTK_WIDGET_CLASS(class);
    widget_class->measure = octoshield_brand_measure;
    widget_class->size_allocate = octoshield_brand_size_allocate;
    widget_class->snapshot = octoshield_brand_snapshot;
    gtk_widget_class_set_accessible_role(widget_class, GTK_ACCESSIBLE_ROLE_PRESENTATION);
    G_OBJECT_CLASS(class)->dispose = octoshield_brand_dispose;
}

static void octoshield_brand_init(OctoshieldBrand *brand)
{
    brand->picture = gtk_picture_new();
    gtk_picture_set_content_fit(GTK_PICTURE(brand->picture), GTK_CONTENT_FIT_CONTAIN);
    gtk_picture_set_can_shrink(GTK_PICTURE(brand->picture), TRUE);
    gtk_picture_set_alternative_text(GTK_PICTURE(brand->picture), "OctoShield lion and shield");
    gtk_widget_set_parent(brand->picture, GTK_WIDGET(brand));
}

typedef struct {
    const char *id;
    const char *title;
    const char *description;
    const char *impact;
    gboolean privileged;
    gboolean changes;
    const char *args[5];
} Action;

/* This registry is also the parity map for the terminal interface. */
static const Action actions[] = {
    {"status", "Inspect system", "Firewall, listening ports, services and encryption information.", NULL, TRUE, FALSE, {"status", NULL}},
    {"firewall", "Network firewall", "Apply the Conference firewall profile on Wi-Fi and Ethernet.", "Apply the Conference profile's incoming policy while allowing outgoing connections. The helper previews the policy and existing inbound rules before changing them. Container-published ports need separate review.", TRUE, TRUE, {"apply", "firewall", NULL}},
    {"usb-policy", "USB authorization", "Enroll trusted devices and block unfamiliar USB hardware.", "Disconnect untrusted devices now. Keep your required keyboard, mouse and trusted adapters connected. You will review the actual USB policy before enrollment; an incorrectly enrolled input device could lock you out.", TRUE, TRUE, {"apply", "usb", NULL}},
    {"network", "Connection privacy", "Apply the Conference profile's connection and discovery settings.", "Apply the Conference profile's automatic connection and discovery choices. Saved connections and local name resolution may change; Access & exceptions can restore an individual trusted connection.", TRUE, TRUE, {"apply", "network", NULL}},
    {"services", "Listening services", "Apply the Conference profile's service settings.", "The helper previews how the Conference profile changes installed services. Remote sessions, Bluetooth input devices and printing may disconnect when their services are stopped.", TRUE, TRUE, {"apply", "services", NULL}},
    {"updates", "Security updates", "Enable Ubuntu's unattended security update mechanism.", "Install or configure unattended security updates. Package changes can take several minutes. Keep this window open while the package manager finishes.", TRUE, TRUE, {"apply", "updates", NULL}},
    {"apparmor", "Application confinement", "Enable the available AppArmor security service.", "Enable the installed AppArmor confinement mechanism. This does not create profiles for unconfined applications or guarantee that every application is confined.", TRUE, TRUE, {"apply", "apparmor", NULL}},
    {"monitor", "Security event monitoring", "Watch firewall, authentication and blocked USB events.", "Enable the system event collector. It reports meaningful thresholds and does not claim to detect passive sniffing or every attack. Desktop notifications are enabled separately for your user.", TRUE, TRUE, {"apply", "monitor", NULL}},
    {"desktop-apply", "Protect GNOME session", "Five-minute idle lock; removable-media and sharing controls.", "Set a five-minute idle timeout and immediate locking, disable media automount and autorun, and disable available per-user GNOME RDP/VNC controls. Your original settings are backed up privately.", FALSE, TRUE, {"desktop", "apply", NULL}},
    {"desktop-restore", "Restore GNOME settings", "Restore your recorded original desktop preferences.", "Restore the desktop settings recorded before OctoShield first changed them. Screen locking or desktop sharing may become less restrictive. System firewall and USB policy remain separate.", FALSE, TRUE, {"desktop", "restore", NULL}},
    {"desktop-status", "Inspect GNOME settings", "Read the current controls in your own desktop session.", NULL, FALSE, FALSE, {"desktop", "status", NULL}},
    {"usb-list", "Refresh device list", "Refresh connected devices and their current authorization.", NULL, TRUE, FALSE, {"usb", "devices", NULL}},
    {"monitor-status", "System monitor status", "Inspect the privileged collector's service state.", NULL, TRUE, FALSE, {"monitor", "status", NULL}},
    {"monitor-logs", "Service log", "Read recent collector service messages.", NULL, TRUE, FALSE, {"monitor", "logs", NULL}},
    {"monitor-disable", "Disable system monitoring", "Stop collecting new security-event notifications.", "Stop the OctoShield system monitor. Existing firewall, USB and other preventive controls remain configured, but monitoring will stop reporting new events.", TRUE, TRUE, {"monitor", "disable", NULL}},
    {"notify-enable", "Enable desktop notifications", "Receive security alerts in this user's GNOME session.", "Enable this user's notification service. The system collector must already be installed and running. GNOME notification preferences and Do Not Disturb can affect visibility.", FALSE, TRUE, {"monitor", "enable-desktop", NULL}},
    {"notify-disable", "Disable desktop notifications", "Stop notifications for this user without changing policy.", "Disable the notification service for this user. The system collector and preventive controls continue independently.", FALSE, TRUE, {"monitor", "disable-desktop", NULL}},
    {"notify-status", "Desktop notification status", "Inspect this user's notification service.", NULL, FALSE, FALSE, {"monitor", "status", NULL}},
    {"backups", "Refresh activity", "Read recent private system change records.", NULL, TRUE, FALSE, {"backups", NULL}},
    {"repair", "Repair system", "Inspect and clean up known retired OctoShield settings.", "Review the exact retired settings to repair. Changes run through this administrator session after your confirmation.", TRUE, TRUE, {"repair", NULL}},
    {"recovery", "Read recovery guide", "Inspect the installed recovery and backup instructions.", NULL, FALSE, FALSE, {"recovery", NULL}},
    {"update-check", "Check for OctoShield updates", "Check the official GitHub release for a newer Debian package.", NULL, FALSE, FALSE, {"updates", "check", NULL}}
};

/* GNOME 46 and 50 ship this exact invocation in their Users desktop entry:
 * panels/system/users/gnome-users-panel.desktop.in. Users is a System subpage,
 * not the removed pre-46 user-accounts panel. Keep the executable path fixed. */
static const char *const accounts_argv[] = {
    "/usr/bin/gnome-control-center", "system", "users", NULL
};

typedef struct {
    App *app;
    const Action *action;
} Binding;

typedef struct {
    App *app;
    gchar *title;
    gchar *impact;
    GStrv argv;
    guint editor_revision;
    gboolean changes;
    gboolean automatic;
} Request;

typedef struct {
    Operation *operation;
    GInputStream *input;
    GByteArray *line;
    gboolean protocol;
    gboolean eof;
    gboolean discarding;
} Reader;

struct Operation {
    App *app;
    GSubprocess *process;
    GOutputStream *answers;
    Reader out;
    Reader err;
    gchar *title;
    GString *review;
    GString *data_output;
    gchar *profile_target;
    gboolean profile_save;
    gboolean preferences_saved;
    const char *leave_after_save;
    guint editor_revision;
    gboolean profile_create;
    gboolean profile_delete;
    OctoshieldEvent deferred;
    guint64 last_prompt_id;
    guint64 current_prompt_id;
    gchar *answer;
    gboolean exited;
    gboolean exit_success;
    int exit_code;
    gboolean done_seen;
    gboolean reported_success;
    gboolean change_started_known;
    gboolean change_started;
    gboolean protocol_failed;
    gboolean waiting_confirmation;
    gboolean answer_pending;
    gboolean input_closed;
    gboolean review_truncated;
    gboolean container_change;
    gboolean status_refresh;
    gboolean data_seen;
    gboolean data_truncated;
    gboolean structured_data;
    gboolean session_operation;
    gboolean changes;
    gboolean background;
    gchar *failure_reason;
    gboolean revoked;
    gboolean firewall_change;
    gboolean connection_change;
    gboolean privacy_save;
    gboolean access_change;
    gboolean access_withdrawal;
    gboolean automatic;
    Inspection inspection;
    guint64 request_id;
};

struct Session {
    App *app;
    GSubprocess *process;
    GOutputStream *input;
    GInputStream *output;
    GByteArray *line;
    GQueue writes;
    gchar *writing;
    gboolean ready;
    gboolean closed;
    gboolean exited;
    gboolean eof;
    guint64 next_request;
};

static const struct { const char *key; const char *title; const char *short_name; const char *effect; } main_checks[] = {
    {"firewall", "Network firewall", "Firewall", "Reinstate the original UFW rules and enabled state."},
    {"usb", "USB authorization", "USB", "Return to the earlier USB policy. Devices may disconnect."},
    {"network", "Connection privacy", "Network", "Return to saved network settings without reconnecting."},
    {"services", "Listening services", "Services", "Reinstate earlier service and socket states."},
    {"monitor", "Monitoring", "Monitoring", "Reinstate the earlier system collector state."}
};

struct App {
    AdwApplication *application;
    GtkWindow *window;
    AdwToastOverlay *toasts;
    GtkStack *pages;
    GtkListBox *navigation;
    AdwStyleManager *style_manager;
    GPtrArray *brand_pictures;
    gulong theme_handler;
    gulong contrast_handler;
    GtkCssProvider *style;
    AdwOverlaySplitView *split;
    AdwWindowTitle *page_title;
    GtkWidget *collector_toggle, *notify_toggle;
    AdwActionRow *collector_state, *notify_state;
    GtkLabel *monitor_counts;
    gboolean notify_reading;
    GtkWindow *updates_window;
    GtkWidget *update_check;
    GtkTextBuffer *log;
    GtkWidget *progress;
    guint progress_timer;
    GtkWindow *result_window;
    GtkWidget *activity_button;
    gchar *result_title;
    gchar *result_summary;
    gchar *diagnostic;
    gboolean result_failed;
    GtkLabel *activity;
    GtkSpinner *spinner;
    GPtrArray *operation_widgets;
    AdwMessageDialog *confirmation;
    AdwMessageDialog *preview;
    Operation *operation;
    GPtrArray *status_rows;
    GPtrArray *profile_selectors;
    GPtrArray *profile_ids;
    GtkLabel *overview_title;
    GtkLabel *overview_summary;
    GtkLabel *checked_label;
    GtkLabel *usb_pending;
    GtkButton *profile_switch;
    GtkLabel *overview_issues;
    guint overview_rows;
    const char *review_focus, *alert_topic;
    GStrv alert_targets;
    const char *diagnostics_topic;
    char diagnostics_target[65];
    GtkLabel *profile_details;
    GtkLabel *profile_issue;
    GtkEditable *profile_name;
    GtkListBox *history;
    GtkLabel *history_note;
    GtkWidget *repair_group;
    GtkWidget *repair_action;
    GtkWidget *unfinished;
    AdwActionRow *unfinished_rows[G_N_ELEMENTS(main_checks)];
    AdwActionRow *restore_rows[G_N_ELEMENTS(main_checks)];
    GtkWidget *profile_create;
    GtkWidget *profile_save;
    GtkWidget *profile_editor;
    GtkWidget *profile_fields;
    GtkWidget *profile_list;
    GtkListBox *profile_cards;
    GtkCheckButton *transfer;
    GtkExpander *create_group;
    GtkExpander *assignments;
    GtkLabel *editor_title;
    GtkLabel *editor_scope;
    GtkExpander *editor_usb, *editor_connections;
    gboolean profile_dirty;
    JsonObject *profile_assignments;
    guint editor_revision;
    GtkLabel *update_status;
    GtkLinkButton *update_link;
    GtkDropDown *global_profile;
    GtkDropDown *edit_profile;
    GtkDropDown *access_profile;
    GtkDropDown *access_preset;
    GtkDropDown *access_scope;
    GtkDropDown *access_network;
    GtkDropDown *access_protocol;
    GtkDropDown *access_duration;
    GtkCheckButton *access_disconnect;
    GtkEditable *access_ports;
    GtkEditable *access_source;
    GtkEditable *access_interface;
    GtkWidget *access_custom;
    GtkWidget *access_address;
    GtkWidget *access_network_row;
    GtkListBox *access_rules;
    GtkListBox *access_saved;
    GtkWidget *access_pending;
    GtkWidget *access_recovery;
    GtkExpander *access_form;
    GtkLabel *access_stamp;
    gint64 access_observed_at;
    GtkLabel *access_summary;
    GtkLabel *access_editing;
    GtkButton *access_submit;
    GtkLabel *access_recovery_summary;
    GtkLabel *access_recovery_detail;
    GtkButton *access_inspect;
    GtkButton *access_apply;
    GtkButton *access_restore;
    GtkButton *access_reconcile;
    GtkButton *access_last_change;
    GtkExpander *access_failure;
    GtkTextBuffer *access_failure_log;
    gchar *access_edit_id;
    gchar *access_edit_profile;
    gchar *access_inspected_profile;
    gchar *access_transaction;
    gchar *access_network_identity;
    gchar *firewall_profile;
    gboolean access_profile_invalid;
    gboolean access_profile_initialized;
    gboolean access_syncing;
    gboolean access_ready;
    gboolean access_can_apply;
    gboolean access_can_restore;
    gboolean access_can_reconcile;
    JsonArray *connection_data;
    GPtrArray *lan_options;
    GtkDropDown *privacy_connection;
    GtkDropDown *privacy_autoconnect;
    GtkDropDown *privacy_discovery;
    GtkDropDown *privacy_mac;
    GtkWidget *privacy_mac_row;
    GtkWidget *privacy_save;
    GtkWidget *privacy_connect;
    GtkWidget *privacy_discard;
    GtkWidget *privacy_first;
    GtkWidget *privacy_next;
    char privacy_cursor[37];
    char privacy_next_cursor[37];
    char privacy_runtime[37];
    GtkListBox *privacy_findings;
    AdwActionRow *privacy_rows[3];
    gchar *privacy_target;
    gchar *privacy_token;
    gboolean privacy_syncing;
    GtkLabel *privacy_summary;
    GtkLabel *privacy_source;
    GtkLabel *diagnostics_title;
    GtkLabel *diagnostics_summary;
    GtkListBox *diagnostics_findings;
    JsonObject *container_plan;
    GtkWidget *container_apply;
    guint private_refresh;
    guint private_refresh_manual;
    guint private_refresh_idle;
    gint64 access_checked_at;
    gint64 connections_checked_at;
    gboolean access_loaded;
    gboolean connections_loaded;
    gboolean connections_incomplete;
    GtkWidget *usb_records;
    GtkListBox *usb_devices;
    GtkListBox *usb_saved;
    GtkLabel *usb_saved_summary;
    GtkButton *usb_action;
    gboolean usb_activation;
    GtkDropDown *usb_enroll_profile;
    GPtrArray *usb_inventory_rows;
    GHashTable *usb_requested;
    AdwMessageDialog *usb_prompt;
    gchar *usb_profile;
    gchar *usb_inventory_signature;
    gboolean local_session_ready;
    gboolean auth_required;
    gboolean usb_review_launch;
    gboolean usb_automatic;
    gboolean shutting_down;
    Session *session;
    Request *pending_request;
    GtkStack *access_pages;
    GtkLabel *access_status;
    GtkButton *unlock;
    GtkButton *unlock_primary;
    GDBusProxy *login_session;
    GDBusConnection *login_bus;
    guint sleep_watch;
    guint logout_watch;
    guint login_generation;
    gboolean suspending;
    gboolean checking_login;
    GHashTable *setting_choices;
    gchar *active_profile;
    guint refresh_timer;
    gint64 status_not_before;
    gboolean cache_valid;
    gboolean usb_inventory;
    gboolean usb_cache_valid;
    gint64 usb_status_not_before;
    gboolean refresh_session_service;
    gboolean smoke_test;
};

static void operation_maybe_finish(Operation *operation);
static void update_actions(App *app);
static void read_next(Reader *reader);
static void show_confirmation(Operation *operation, const OctoshieldEvent *event);
static gboolean refresh_status(gpointer data);
static void handle_data_log(App *app, const char *text);
static const char *selected_profile(App *app, GtkDropDown *selector);
static void profile_actions(App *app);
static void profile_saved(App *app);
static void show_editor(App *app, gboolean editing);
static void leave_editor(App *app, const char *page);
static void render_profile_cards(App *app, JsonArray *catalog, const char *badge);
static void open_profile_editor(App *app, const char *id);
static void maybe_prompt_usb(App *app);
static void launch_request(Request *request);
static void session_unlock(App *app);
static void review_notification(App *app);
static void session_revoke(App *app, const char *reason);
static void clear_activity(App *app);
static void render_status(App *app, JsonObject *root);
static void render_usb_status(App *app, JsonObject *usb);
static void request_usb_saved(App *app);
static void login_check(App *app);
static gboolean session_send(Session *session, JsonBuilder *builder);
static gboolean refresh_private(gpointer data);
static gboolean show_access(App *app, JsonObject *root);
static gboolean show_connections(App *app, JsonObject *root);
static void privacy_actions(App *app, gboolean enabled);
static void privacy_clear_draft(App *app);
static GtkDropDown *privacy_field(App *app, guint i);
static void privacy_findings(App *app, JsonObject *root);
static void inspect_diagnostics(App *app, const char *topic, guint offset, const char *target);
static gboolean show_diagnostics(App *app, JsonObject *root);
static gboolean show_container_plan(App *app, JsonObject *root);
static void review_status_clicked(GtkButton *button, gpointer data);
static void access_refresh_clicked(GtkButton *button, gpointer data);
static void connections_refresh_clicked(GtkButton *button, gpointer data);
static void focus_reviewed_row(App *app);
static gboolean boolean_member(JsonObject *object, const char *key);
static gboolean boolean_member_valid(JsonObject *object, const char *name);
static void clear_list(GtkListBox *list);
static gboolean show_activity(App *app, JsonObject *root);
static void access_cancel_edit(GtkButton *button, gpointer data);
static gboolean access_revokes_edit(App *app, const char *profile, const char *id);
static void access_update_actions(App *app, gboolean enabled);
static void access_invalidate(App *app, const char *message);
static void access_clear_rules(App *app);
static void access_refresh_stamp(App *app);
static void access_retain_failure(App *app);
static gboolean administrator_ready(App *app)
{
    return !app->auth_required || (app->session != NULL && app->session->ready && !app->session->closed);
}

static void reset_profile_choices(App *app)
{
    if (app->profile_save) g_object_set_data(G_OBJECT(app->profile_save), "fields", NULL);
    if (app->editor_usb) {
        gtk_expander_set_child(app->editor_usb, NULL);
        gtk_expander_set_expanded(app->editor_usb, FALSE);
        gtk_expander_set_child(app->editor_connections, NULL);
        gtk_expander_set_expanded(app->editor_connections, FALSE);
    }
    GHashTableIter iter;
    gpointer value;
    g_hash_table_iter_init(&iter, app->setting_choices);
    while (g_hash_table_iter_next(&iter, NULL, &value)) {
        g_object_set_data(G_OBJECT(value), "saved-value", NULL);
        gtk_drop_down_set_model(value, NULL);
        adw_action_row_set_subtitle(g_object_get_data(G_OBJECT(value), "row"), NULL);
    }
}

static const char *brand_resource(App *app)
{
    return adw_style_manager_get_dark(app->style_manager) ? BRAND_RESOURCE_DARK : BRAND_RESOURCE_LIGHT;
}

static void branding_changed(AdwStyleManager *manager, GParamSpec *property, gpointer data)
{
    (void)manager;
    (void)property;
    App *app = data;
    /* Let the system high contrast palette own colors and focus rings. */
    if (adw_style_manager_get_high_contrast(app->style_manager))
        gtk_css_provider_load_from_string(app->style, ".shield-hero, .shield-progress { padding: 14px; border: 2px solid currentColor; }");
    else
        gtk_css_provider_load_from_resource(app->style, adw_style_manager_get_dark(app->style_manager)
            ? "/io/vdm/OctoShield/ui/dark.css" : "/io/vdm/OctoShield/ui/light.css");
    for (guint i = 0; i < app->brand_pictures->len; i++)
        gtk_picture_set_resource(g_ptr_array_index(app->brand_pictures, i), brand_resource(app));
}

static GtkWidget *brand_widget(App *app, int width, int height)
{
    OctoshieldBrand *brand = g_object_new(octoshield_brand_get_type(), NULL);
    brand->width = width;
    brand->height = height;
    gtk_widget_set_halign(GTK_WIDGET(brand), GTK_ALIGN_CENTER);
    gtk_widget_set_valign(GTK_WIDGET(brand), GTK_ALIGN_CENTER);
    gtk_picture_set_resource(GTK_PICTURE(brand->picture), brand_resource(app));
    g_ptr_array_add(app->brand_pictures, brand->picture);
    return GTK_WIDGET(brand);
}

static void branding_clear(App *app)
{
    if (app->refresh_timer != 0) {
        g_source_remove(app->refresh_timer);
        app->refresh_timer = 0;
    }
    g_clear_pointer(&app->status_rows, g_ptr_array_unref);
    g_clear_pointer(&app->profile_selectors, g_ptr_array_unref);
    g_clear_pointer(&app->profile_ids, g_ptr_array_unref);
    g_clear_pointer(&app->profile_assignments, json_object_unref);
    g_clear_pointer(&app->usb_inventory_rows, g_ptr_array_unref);
    g_clear_pointer(&app->usb_requested, g_hash_table_unref);
    g_clear_pointer(&app->usb_profile, g_free);
    g_clear_pointer(&app->usb_inventory_signature, g_free);
    g_clear_pointer(&app->setting_choices, g_hash_table_unref);
    g_clear_pointer(&app->active_profile, g_free);
    if (app->private_refresh_idle != 0) g_source_remove(app->private_refresh_idle);
    app->private_refresh_idle = 0;
    g_clear_pointer(&app->firewall_profile, g_free);
    g_clear_pointer(&app->access_edit_id, g_free);
    g_clear_pointer(&app->access_edit_profile, g_free);
    g_clear_pointer(&app->access_inspected_profile, g_free);
    g_clear_pointer(&app->access_transaction, g_free);
    g_clear_pointer(&app->access_network_identity, g_free);
    privacy_clear_draft(app);
    g_clear_pointer(&app->connection_data, json_array_unref);
    g_clear_pointer(&app->lan_options, g_ptr_array_unref);
    g_clear_pointer(&app->container_plan, json_object_unref);
    if (app->theme_handler != 0) {
        g_signal_handler_disconnect(app->style_manager, app->theme_handler);
        app->theme_handler = 0;
    }
    if (app->contrast_handler != 0) g_signal_handler_disconnect(app->style_manager, app->contrast_handler);
    if (app->style != NULL) {
        gtk_style_context_remove_provider_for_display(gdk_display_get_default(), GTK_STYLE_PROVIDER(app->style));
        g_clear_object(&app->style);
    }
    g_clear_pointer(&app->brand_pictures, g_ptr_array_unref);
}

static const Action *find_action(const char *id)
{
    for (gsize i = 0; i < G_N_ELEMENTS(actions); i++) {
        if (g_str_equal(actions[i].id, id))
            return &actions[i];
    }
    g_assert_not_reached();
}

static void toast(App *app, const char *message)
{
    adw_toast_overlay_add_toast(app->toasts, adw_toast_new(message));
}

static gchar *diagnostic_report(Operation *operation, int outcome);
static void result_clicked(GtkButton *button, gpointer data);
static gboolean show_progress(gpointer data);
static void end_progress(App *app);

static void append_output(App *app, const char *text, gboolean diagnostic)
{
    if (app->operation != NULL && app->operation->revoked) return;
    /* stderr is independent of the ordered review/confirm stream. A late
     * diagnostic belongs in the log, never in the scope of an approval.
     * Automatic reads buffer output until we know whether they failed. */
    if (app->operation != NULL && app->operation->review != NULL &&
        (!diagnostic || app->operation->automatic)) {
        Operation *operation = app->operation;
        if (operation->waiting_confirmation && app->confirmation != NULL) {
            adw_message_dialog_set_body(app->confirmation, "The review changed. Cancel and review the new information.");
            adw_message_dialog_set_response_enabled(app->confirmation, "accept", FALSE);
            operation->review_truncated = TRUE;
        }
        gsize size = strlen(text);
        if (!operation->review_truncated && size + operation->review->len + 1 <= MAX_REVIEW_BYTES) {
            g_string_append(operation->review, text);
            g_string_append_c(operation->review, '\n');
        } else if (!operation->review_truncated) {
            operation->review_truncated = TRUE;
            g_string_append(operation->review, "\n[Review output exceeded the display limit. Further approval is disabled; inspect the policy through the terminal interface.]\n");
        }
    }
    /* Keep successful background reads out of the preceding user action.
     * The bounded review buffer retains their diagnostics if they fail. */
    if (app->operation != NULL && app->operation->automatic) return;
    GtkTextIter end;
    gtk_text_buffer_get_end_iter(app->log, &end);
    gtk_text_buffer_insert(app->log, &end, text, -1);
    gtk_text_buffer_insert(app->log, &end, "\n", 1);
    gint count = gtk_text_buffer_get_char_count(app->log);
    if (count > MAX_LOG_CHARACTERS) {
        GtkTextIter start;
        GtkTextIter cutoff;
        gtk_text_buffer_get_start_iter(app->log, &start);
        gtk_text_buffer_get_iter_at_offset(app->log, &cutoff, count - MAX_LOG_CHARACTERS / 2);
        gtk_text_iter_forward_line(&cutoff);
        gtk_text_buffer_delete(app->log, &start, &cutoff);
        gtk_text_buffer_get_start_iter(app->log, &start);
        gtk_text_buffer_insert(app->log, &start, "[Older output removed to keep this view responsive.]\n", -1);
    }
}

static void append_log(App *app, const char *text)
{
    append_output(app, text, FALSE);
}

static void show_error(App *app, const char *title, const char *message)
{
    GtkWidget *dialog = adw_message_dialog_new(app->window, title, message);
    adw_message_dialog_add_response(ADW_MESSAGE_DIALOG(dialog), "close", "Close");
    adw_message_dialog_set_close_response(ADW_MESSAGE_DIALOG(dialog), "close");
    gtk_window_present(GTK_WINDOW(dialog));
}

static GtkWidget *plain_text_scroller(const char *text)
{
    GtkWidget *view = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(view), FALSE);
    gtk_text_view_set_cursor_visible(GTK_TEXT_VIEW(view), FALSE);
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(view), GTK_WRAP_WORD_CHAR);
    gtk_text_view_set_left_margin(GTK_TEXT_VIEW(view), 12);
    gtk_text_view_set_right_margin(GTK_TEXT_VIEW(view), 12);
    gtk_text_view_set_top_margin(GTK_TEXT_VIEW(view), 12);
    gtk_text_view_set_bottom_margin(GTK_TEXT_VIEW(view), 12);
    gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(view)), text, -1);
    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_min_content_height(GTK_SCROLLED_WINDOW(scroll), 120);
    gtk_scrolled_window_set_max_content_height(GTK_SCROLLED_WINDOW(scroll), 275);
    gtk_scrolled_window_set_propagate_natural_height(GTK_SCROLLED_WINDOW(scroll), TRUE);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), view);
    gtk_widget_add_css_class(scroll, "card");
    return scroll;
}

static void close_answers(Operation *operation)
{
    if (!operation->input_closed) {
        operation->input_closed = TRUE;
        /* Closing the decision channel denies a future prompt. Never signal a
         * privileged process in the middle of a configuration mutation. */
        if (!operation->answer_pending)
            if (!operation->session_operation) g_output_stream_close(operation->answers, NULL, NULL);
    }
}

static void operation_present_details(Operation *operation)
{
    if (!operation->automatic) return;
    operation->automatic = FALSE;
    App *app = operation->app;
    clear_activity(app);
    gtk_text_buffer_set_text(app->log, operation->review->str, -1);
}

static void protocol_error(Operation *operation, const char *message)
{
    if (operation->revoked) return;
    operation_present_details(operation);
    if (!operation->protocol_failed) {
        operation->protocol_failed = TRUE;
        append_log(operation->app, message);
        append_log(operation->app, "The decision channel was closed. Waiting for the helper to finish; changes already made are not automatically undone.");
    }
    close_answers(operation);
    if (operation->session_operation) session_revoke(operation->app, "The administrator connection was interrupted. Unlock to continue.");
    octoshield_event_clear(&operation->deferred);
    operation->waiting_confirmation = FALSE;
    if (operation->app->confirmation != NULL) {
        AdwMessageDialog *dialog = operation->app->confirmation;
        operation->app->confirmation = NULL;
        gtk_window_close(GTK_WINDOW(dialog));
    }
    update_actions(operation->app);
}

static void answer_written(GObject *source, GAsyncResult *result, gpointer data)
{
    Operation *operation = data;
    g_autoptr(GError) error = NULL;
    gsize written = 0;
    if (!g_output_stream_write_all_finish(G_OUTPUT_STREAM(source), result, &written, &error)) {
        g_autofree gchar *message = g_strdup_printf("Unable to send the decision: %s", error->message);
        protocol_error(operation, message);
    }
    operation->answer_pending = FALSE;
    g_clear_pointer(&operation->answer, g_free);
    if (operation->input_closed && !operation->session_operation)
        g_output_stream_close(operation->answers, NULL, NULL);
    if (operation->deferred.text != NULL && !operation->protocol_failed &&
        !operation->exited && !operation->done_seen) {
        show_confirmation(operation, &operation->deferred);
        octoshield_event_clear(&operation->deferred);
    }
    update_actions(operation->app);
    operation_maybe_finish(operation);
}

static void confirmation_response(AdwMessageDialog *dialog, const char *response, gpointer data)
{
    App *app = data;
    if (app->confirmation != dialog) return;
    app->confirmation = NULL;
    Operation *operation = app->operation;
    if (operation == NULL || !operation->waiting_confirmation)
        return;
    operation->waiting_confirmation = FALSE;
    if (operation->input_closed || operation->exited)
        return;
    gboolean accepted = g_str_equal(response, "accept") && !operation->review_truncated &&
        !operation->protocol_failed && !operation->revoked && administrator_ready(app) &&
        GPOINTER_TO_SIZE(g_object_get_data(G_OBJECT(dialog), "review-length")) == operation->review->len;
    append_log(app, accepted ? "Decision: continue with the reviewed change." : "Decision: decline this change.");
    g_string_truncate(operation->review, 0);
    operation->review_truncated = FALSE;
    if (operation->session_operation) {
        g_autoptr(JsonBuilder) builder = json_builder_new();
        json_builder_begin_object(builder);
        json_builder_set_member_name(builder, "type"); json_builder_add_string_value(builder, "answer");
        json_builder_set_member_name(builder, "request"); json_builder_add_int_value(builder, (gint64)operation->request_id);
        json_builder_set_member_name(builder, "id"); json_builder_add_int_value(builder, (gint64)operation->current_prompt_id);
        json_builder_set_member_name(builder, "allow"); json_builder_add_boolean_value(builder, accepted);
        json_builder_end_object(builder);
        if (!session_send(app->session, builder)) protocol_error(operation, "The administrator session is unavailable.");
    } else {
        operation->answer_pending = TRUE;
        operation->answer = g_strdup_printf("%" G_GUINT64_FORMAT " %s\n", operation->current_prompt_id, accepted ? "yes" : "no");
        g_output_stream_write_all_async(operation->answers, operation->answer, strlen(operation->answer), G_PRIORITY_DEFAULT,
                                       NULL, answer_written, operation);
    }
    if (!operation->revoked)
        app->progress_timer = g_timeout_add(400, show_progress, app);
    update_actions(app);
}

static void show_confirmation(Operation *operation, const OctoshieldEvent *event)
{
    App *app = operation->app;
    operation_present_details(operation);
    operation->waiting_confirmation = TRUE;
    const char *text = event->text;
    operation->current_prompt_id = event->id;
    end_progress(app);
    GtkWidget *dialog = adw_message_dialog_new(app->window, operation->title, NULL);
    gtk_widget_add_css_class(dialog, "shield-dialog");
    gtk_window_set_destroy_with_parent(GTK_WINDOW(dialog), TRUE);
    g_object_set_data(G_OBJECT(dialog), "review-length", GSIZE_TO_POINTER(operation->review->len));
    /* Put the helper's exact decision first. The evidence remains selectable
     * plain text, including long device and firewall rule lists. */
    g_autofree gchar *review = g_strconcat(text, "\n\n", operation->review->str, NULL);
    adw_message_dialog_set_extra_child(ADW_MESSAGE_DIALOG(dialog), plain_text_scroller(review));
    gboolean enrollment = g_strcmp0(event->code, "usb_include") == 0;
    gboolean identify = g_strcmp0(event->code, "usb_identify") == 0;
    adw_message_dialog_add_responses(ADW_MESSAGE_DIALOG(dialog), "decline", enrollment ? "Skip" : "Cancel",
                                     "accept", enrollment ? "Include" : identify ? "Recognize device" : "Apply change", NULL);
    adw_message_dialog_set_response_appearance(ADW_MESSAGE_DIALOG(dialog), "accept", ADW_RESPONSE_SUGGESTED);
    adw_message_dialog_set_default_response(ADW_MESSAGE_DIALOG(dialog), "decline");
    adw_message_dialog_set_close_response(ADW_MESSAGE_DIALOG(dialog), "decline");
    if (operation->review_truncated || !*text) {
        operation->review_truncated = TRUE;
        adw_message_dialog_set_body(ADW_MESSAGE_DIALOG(dialog), "The review is incomplete. Cancel and inspect the current state.");
        adw_message_dialog_set_response_enabled(ADW_MESSAGE_DIALOG(dialog), "accept", FALSE);
    }
    app->confirmation = ADW_MESSAGE_DIALOG(dialog);
    g_signal_connect(dialog, "response", G_CALLBACK(confirmation_response), app);
    update_actions(app);
    gtk_window_present(GTK_WINDOW(dialog));
}

static void handle_line(Reader *reader)
{
    Operation *operation = reader->operation;
    if (operation->revoked || reader->line->len == 0)
        return;
    if (!reader->protocol) {
        g_autofree gchar *safe = octoshield_text_sanitize((const gchar *)reader->line->data, reader->line->len);
        append_output(operation->app, safe, TRUE);
        return;
    }
    OctoshieldEvent event = {0};
    g_autoptr(GError) error = NULL;
    if (!octoshield_event_parse((const gchar *)reader->line->data, reader->line->len, &event, &error)) {
        g_autofree gchar *message = g_strdup_printf("Invalid helper response: %s", error->message);
        protocol_error(operation, message);
        return;
    }
    if (operation->done_seen) {
        protocol_error(operation, "The helper sent data after its completion result.");
        octoshield_event_clear(&event);
        return;
    }
    switch (event.type) {
    case OCTOSHIELD_EVENT_DATA:
        if (operation->data_output == NULL || operation->data_seen || operation->data_output->len != 0) {
            protocol_error(operation, "Unexpected structured helper result.");
        } else {
            if (strlen(event.text) < MAX_REVIEW_BYTES) g_string_assign(operation->data_output, event.text);
            else operation->data_truncated = TRUE;
        }
        break;
    case OCTOSHIELD_EVENT_LOG:
        if (operation->failure_reason == NULL && g_strcmp0(event.code, "error") == 0 && *event.text)
            operation->failure_reason = g_utf8_substring(event.text, 0, MIN(360, g_utf8_strlen(event.text, -1)));
        if (operation->profile_save && g_strcmp0(event.code, "profile_saved") == 0)
            operation->preferences_saved = TRUE;
        /* Keep private profile records out of the operation log. */
        if (operation->inspection != PROFILE_INSPECTION) append_log(operation->app, event.text);
        if (operation->data_output != NULL && !operation->data_truncated && !operation->structured_data) {
            /* These three read-only commands emit JSON only. api::flush can
             * split either at a newline or after 4096 characters. JSON's raw
             * newlines are token whitespace, so concatenating preserves both
             * pretty-printed output and compact records split mid-string. */
            if (operation->data_output->len + strlen(event.text) < MAX_REVIEW_BYTES)
                g_string_append(operation->data_output, event.text);
            else operation->data_truncated = TRUE;
        }
        break;
    case OCTOSHIELD_EVENT_CONFIRM:
        if (event.id <= operation->last_prompt_id || operation->waiting_confirmation ||
            operation->deferred.text != NULL || operation->input_closed) {
            protocol_error(operation, "The helper sent an unexpected or overlapping confirmation request.");
        } else {
            operation->last_prompt_id = event.id;
            if (operation->answer_pending) {
                operation->deferred = event;
                event = (OctoshieldEvent){0};
            } else {
                show_confirmation(operation, &event);
            }
        }
        break;
    case OCTOSHIELD_EVENT_DONE:
        if (operation->waiting_confirmation || operation->deferred.text != NULL) {
            protocol_error(operation, "The helper finished while a decision was still pending.");
        }
        operation->done_seen = TRUE;
        operation->reported_success = event.success;
        operation->change_started_known = event.change_started_known;
        operation->change_started = event.change_started;
        break;
    default:
        protocol_error(operation, "The helper sent an unsupported event.");
        break;
    }
    octoshield_event_clear(&event);
}

static void bytes_read(GObject *source, GAsyncResult *result, gpointer data)
{
    Reader *reader = data;
    Operation *operation = reader->operation;
    g_autoptr(GError) error = NULL;
    g_autoptr(GBytes) bytes = g_input_stream_read_bytes_finish(G_INPUT_STREAM(source), result, &error);
    /* Keep draining an already running user helper without redisplaying any
     * of its private results after a lock. */
    if (operation->revoked) {
        if (bytes != NULL && g_bytes_get_size(bytes) > 0) read_next(reader);
        else {
            reader->eof = TRUE;
            operation_maybe_finish(operation);
        }
        return;
    }
    if (bytes == NULL || g_bytes_get_size(bytes) == 0) {
        if (error != NULL) {
            g_autofree gchar *message = g_strdup_printf("Unable to read helper output: %s", error->message);
            protocol_error(operation, message);
        }
        if (reader->line->len != 0 && !reader->discarding) {
            if (reader->protocol)
                protocol_error(operation, "The helper closed its output in the middle of a JSON event.");
            else
                handle_line(reader);
        }
        reader->eof = TRUE;
        operation_maybe_finish(operation);
        return;
    }
    gsize size = 0;
    const guint8 *buffer = g_bytes_get_data(bytes, &size);
    for (gsize i = 0; i < size; i++) {
        if (buffer[i] == '\n') {
            if (!reader->discarding)
                handle_line(reader);
            g_byte_array_set_size(reader->line, 0);
            reader->discarding = FALSE;
        } else if (!reader->discarding) {
            if (reader->line->len >= MAX_PROTOCOL_LINE) {
                if (reader->protocol)
                    protocol_error(operation, "A helper response exceeded the allowed line length.");
                else
                    append_output(operation->app, "[An oversized diagnostic line was omitted.]", TRUE);
                reader->discarding = TRUE;
                g_byte_array_set_size(reader->line, 0);
            } else {
                g_byte_array_append(reader->line, &buffer[i], 1);
            }
        }
    }
    read_next(reader);
}

static void read_next(Reader *reader)
{
    g_input_stream_read_bytes_async(reader->input, 4096, G_PRIORITY_DEFAULT, NULL, bytes_read, reader);
}

static void process_waited(GObject *source, GAsyncResult *result, gpointer data)
{
    Operation *operation = data;
    g_autoptr(GError) error = NULL;
    operation->exit_success = g_subprocess_wait_finish(G_SUBPROCESS(source), result, &error) &&
                              g_subprocess_get_successful(operation->process);
    if (error == NULL && g_subprocess_get_if_exited(operation->process))
        operation->exit_code = g_subprocess_get_exit_status(operation->process);
    operation->exited = TRUE;
    if (error != NULL && !operation->revoked) {
        g_autofree gchar *message = g_strdup_printf("Unable to collect the helper's exit result: %s", error->message);
        append_log(operation->app, message);
    }
    /* The pipe can contain the final event even after wait reports exit. */
    operation_maybe_finish(operation);
}

static void release_operation(Operation *operation)
{
    App *app = operation->app;
    end_progress(app);
    app->operation = NULL;
    g_byte_array_unref(operation->out.line);
    g_byte_array_unref(operation->err.line);
    g_clear_object(&operation->process);
    g_string_free(operation->review, TRUE);
    if (operation->data_output != NULL) g_string_free(operation->data_output, TRUE);
    octoshield_event_clear(&operation->deferred);
    g_free(operation->answer);
    g_free(operation->profile_target);
    g_free(operation->failure_reason);
    g_free(operation->title);
    g_free(operation);
    update_actions(app);
}

static void remember_result(Operation *op, gboolean success, int outcome)
{
    App *app = op->app;
    if (op->automatic || outcome == 3) return;
    app->result_title = g_strdup(op->title);
    app->result_failed = !success;
    app->diagnostic = diagnostic_report(op, outcome);
    if (!success) {
        gboolean untouched = outcome == 6 || (!op->protocol_failed && op->done_seen &&
            !op->reported_success && op->change_started_known && !op->change_started);
        const char *reason = op->failure_reason ? op->failure_reason :
            op->protocol_failed ? "The helper response was invalid." :
            !op->done_seen ? "The helper stopped before returning a result." :
            op->data_output && !op->data_seen && op->reported_success ? "The returned information could not be verified." :
            outcome == 5 ? "The observed settings did not confirm the requested change." :
            "The requested operation could not finish.";
        const char *effect = op->preferences_saved ? "The profile was saved. Live changes did not finish or could not be verified." :
            untouched ? "No protection changes started." :
            !op->changes ? "This inspection did not verify current protection." :
            outcome == 4 ? "Earlier steps may still be active." : "Some settings may have changed.";
        const char *next = op->firewall_change || op->inspection == ACCESS_INSPECTION ? "Refresh Access & exceptions and review the live rules." :
            op->connection_change || op->inspection == CONNECTIONS_INSPECTION ? "Refresh Connection privacy and check the saved and active settings." :
            op->profile_target != NULL ? "Choose the profile again and inspect its saved settings." :
            op->changes ? "Check the last change in Recovery before retrying." :
            "Refresh this view and retry the inspection.";
        const char *warning = op->access_withdrawal && !op->failure_reason ? "Closure unconfirmed. " : "";
        app->result_summary = g_strdup_printf("%s%s\n\n%s %s", warning, reason, effect, next);
    }
    if (app->activity_button != NULL) {
        gtk_widget_set_visible(app->activity_button, TRUE);
        gtk_widget_set_tooltip_text(app->activity_button, success ? "View latest result" : "Review unsuccessful operation");
        if (success) gtk_widget_remove_css_class(app->activity_button, "warning");
        else gtk_widget_add_css_class(app->activity_button, "warning");
    }
    /* Structured inspections already have a destination on their page. */
    if (!op->background && (!success || (!op->changes && op->data_output == NULL)))
        result_clicked(NULL, app);
}

static void release_reset(App *app, const char *message)
{
    gtk_label_set_text(app->update_status, message);
    gtk_link_button_set_uri(app->update_link, "https://github.com/octoleo/octoshield/releases/latest");
    gtk_button_set_label(GTK_BUTTON(app->update_link), "View releases");
}

static void operation_maybe_finish(Operation *operation)
{
    if (!operation->exited || !operation->out.eof || !operation->err.eof || operation->answer_pending)
        return;
    App *app = operation->app;
    if (operation->revoked) {
        release_operation(operation);
        if (app->shutting_down) gtk_window_close(app->window);
        return;
    }
    end_progress(app);
    gboolean success = operation->exit_success && operation->done_seen &&
                       operation->reported_success && !operation->protocol_failed;
    /* Only a complete, unsuccessful mutation may report a specific outcome.
     * A broken pipe or a failed inspection must never look like cancellation. */
    int outcome = operation->done_seen && !operation->reported_success &&
                  !operation->protocol_failed && operation->change_started ?
                  operation->exit_code : 0;
    gboolean changed_access = operation->access_change;
    gboolean changed_firewall = operation->firewall_change;
    gboolean changed_connection = operation->connection_change;
    if (success && operation->privacy_save) privacy_clear_draft(app);
    gboolean changed_container = operation->container_change;
    if (!success) {
        app->private_refresh = 0;
        if (operation->inspection == ACCESS_INSPECTION) access_invalidate(app, "Firewall inspection failed. Read the operation details and inspect again before making changes.");
        if (operation->inspection == CONNECTIONS_INSPECTION) gtk_label_set_text(app->privacy_summary, "Connection inspection failed. Read the operation details and refresh to retry.");
        if (operation->inspection == DIAGNOSTICS_INSPECTION) gtk_label_set_text(app->diagnostics_summary, "Inspection failed. Read the operation details; no conclusion was established.");
    }
    if (success && operation->data_output != NULL && !operation->data_truncated)
        handle_data_log(app, operation->data_output->str);
    if (success && operation->data_output != NULL && !operation->data_seen) {
        append_log(app, "The structured result could not be displayed safely. The textual operation details remain available; no previous view has been treated as a new result.");
        success = FALSE;
        app->private_refresh = 0;
    }
    if (!success && operation->inspection == RELEASE_INSPECTION)
        release_reset(app, "Unable to check releases. Check your connection and try again.");
    if (!success) {
        if (operation->inspection == ACTIVITY_INSPECTION)
            gtk_label_set_text(app->history_note, "Could not verify private records. Refresh to try again.");
        if (operation->inspection == USB_SAVED_INSPECTION)
            gtk_label_set_text(app->usb_saved_summary, "Remembered approvals could not be verified. Refresh to try again.");
        app->private_refresh_manual = 0;
        if (operation->inspection != RELEASE_INSPECTION) operation_present_details(operation);
    } else {
        /* A successful exit alone is not a valid inspection: data_seen above
         * is set only after structured result validation and rendering. */
        if (operation->inspection == ACCESS_INSPECTION && app->access_loaded)
            app->access_checked_at = g_get_monotonic_time();
        if (operation->inspection == CONNECTIONS_INSPECTION && app->connections_loaded)
            app->connections_checked_at = g_get_monotonic_time();
    }
    operation->waiting_confirmation = FALSE;
    if (app->confirmation != NULL) {
        AdwMessageDialog *dialog = app->confirmation;
        app->confirmation = NULL;
        gtk_window_close(GTK_WINDOW(dialog));
    }
    close_answers(operation);
    if (!operation->done_seen)
        append_log(app, "No valid completion result was received. Authentication may have been cancelled, or the helper may have failed. Review the details before retrying.");
    if (success) {
        if (!operation->automatic) {
            gtk_label_set_text(app->activity, "Operation completed");
            append_log(app, "Operation completed successfully.");
            if (operation->changes) {
                if (operation->profile_create) toast(app, "Profile created");
                else if (operation->profile_save) toast(app, "Profile saved");
                else toast(app, "Change completed");
            }
        }
    } else {
        if (outcome == 3) {
            gtk_label_set_text(app->activity, "Review declined");
            append_log(app, "The proposed step was not applied.");
        } else if (outcome == 4) {
            gtk_label_set_text(app->activity, "Operation incomplete");
            append_log(app, "Earlier steps may still be in effect. Review their results before retrying or restoring.");
        } else if (outcome == 5) {
            gtk_label_set_text(app->activity, "Change unverified");
            append_log(app, "Check the current settings and recovery record before retrying.");
        } else if (outcome == 6) {
            gtk_label_set_text(app->activity, "Operation failed before changes");
            append_log(app, "No protection changes were started. Review the details above before retrying.");
        } else if (operation->done_seen && !operation->reported_success &&
            !operation->protocol_failed && operation->change_started_known &&
            !operation->change_started) {
            gtk_label_set_text(app->activity, "Operation did not start — review the details");
            append_log(app, "No protection changes were started. Review the details above before retrying.");
        } else {
            gtk_label_set_text(app->activity, "Operation declined or failed — review the details");
            append_log(app, "Operation declined or failed. Earlier confirmed changes may still be in effect; consult Recovery before retrying.");
        }
        if (outcome == 3) toast(app, "Review declined");
        else if (operation->background) toast(app, "Inspection failed. Review the latest result.");
    }
    if (!success && outcome != 3 && changed_firewall) access_retain_failure(app);
    g_autofree gchar *created = NULL;
    const char *leave = NULL;
    if (operation->profile_target != NULL && operation->editor_revision == app->editor_revision) {
        if (success && operation->profile_create) {
            created = g_steal_pointer(&operation->profile_target);
        } else if (success && operation->profile_delete) {
            gtk_drop_down_set_selected(app->edit_profile, GTK_INVALID_LIST_POSITION);
        } else if (!success && operation->inspection == PROFILE_INSPECTION) {
            gtk_label_set_text(app->editor_scope, "Could not load this profile. Go back and choose Edit to retry.");
        } else if (operation->profile_save && (success || operation->preferences_saved)) {
            profile_saved(app);
            if (success) leave = operation->leave_after_save;
        }
    }
    gboolean reload_usb = operation->changes || operation->status_refresh;
    remember_result(operation, success, outcome);
    if (operation->inspection != USB_DEVICES_INSPECTION) app->usb_inventory = FALSE;
    release_operation(operation);
    refresh_status(app);
    if (reload_usb) request_usb_saved(app);
    if (reload_usb && g_strcmp0(gtk_stack_get_visible_child_name(app->pages), "recovery") == 0)
        app->private_refresh |= ACTIVITY_INSPECTION;
    if (leave != NULL && !app->shutting_down) {
        leave_editor(app, leave);
        if (g_str_equal(leave, "close")) return;
    }
    if (created != NULL && !app->shutting_down && administrator_ready(app))
        open_profile_editor(app, created);
    maybe_prompt_usb(app);
    if (changed_firewall) {
        if (changed_access && success) access_cancel_edit(NULL, app);
        access_invalidate(app, "Inspecting the current firewall after this operation. Your permission draft is retained; recovery never submits it.");
        app->private_refresh |= ACCESS_INSPECTION;
    }
    if (changed_connection) {
        app->connections_loaded = FALSE;
        app->connections_checked_at = 0;
        app->private_refresh |= CONNECTIONS_INSPECTION;
    }
    if (changed_container && success) {
        gtk_label_set_text(app->diagnostics_summary, "The reviewed host ports are now bound to localhost. Keep the generated override in future deployments. See Applied configuration below. Custom routes and firewall paths remain unverified.");
        if (app->container_apply != NULL) gtk_widget_set_sensitive(app->container_apply, FALSE);
        g_clear_pointer(&app->container_plan, json_object_unref);
    }
    if (changed_connection && !success && outcome != 3) {
        app->connections_loaded = FALSE;
        gtk_label_set_text(app->privacy_summary, "The change did not complete. Refreshing actual saved and active settings; the operation details explain the failure.");
    }
    if (app->private_refresh != 0 && app->private_refresh_idle == 0 && !app->shutting_down)
        app->private_refresh_idle = g_idle_add(refresh_private, app);
    if (app->shutting_down) gtk_window_close(app->window);
    else review_notification(app);
}

static void request_free(Request *request)
{
    g_free(request->title);
    g_free(request->impact);
    g_strfreev(request->argv);
    g_free(request);
}

/* Resource invalidation follows allowlisted commands, never UI wording.
 * Attempted mutations also invalidate on partial/uncertain failure. */
static guint changed_private_resources(gsize count, const gchar *const *args)
{
    if (count < 2) return 0;
    if (g_str_equal(args[0], "access")) return ACCESS_INSPECTION;
    if (g_str_equal(args[0], "connections")) return CONNECTIONS_INSPECTION;
    if (g_str_equal(args[0], "apply") || g_str_equal(args[0], "office")) {
        if (g_str_equal(args[1], "firewall")) return ACCESS_INSPECTION;
        if (g_str_equal(args[1], "network")) return CONNECTIONS_INSPECTION;
    }
    if (!g_str_equal(args[0], "profile")) return 0;
    if (g_str_equal(args[1], "apply") || g_str_equal(args[1], "restore")) {
        gsize control = g_str_equal(args[1], "apply") ? 3 : 2;
        if (count == control) return ACCESS_INSPECTION | CONNECTIONS_INSPECTION;
        if (count > control && g_str_equal(args[control], "firewall")) return ACCESS_INSPECTION;
        if (count > control && g_str_equal(args[control], "network")) return CONNECTIONS_INSPECTION;
    }
    if (g_str_equal(args[1], "rule-add") || g_str_equal(args[1], "rule-remove")) return ACCESS_INSPECTION;
    if (g_str_equal(args[1], "save")) return CONNECTIONS_INSPECTION;
    if (g_str_equal(args[1], "set") && count >= 4 && g_str_has_prefix(args[3], "network.")) return CONNECTIONS_INSPECTION;
    if (g_str_equal(args[1], "create") || g_str_equal(args[1], "delete")) return ACCESS_INSPECTION | CONNECTIONS_INSPECTION;
    return 0;
}

static void launch_request(Request *request)
{
    App *app = request->app;
    if (app->operation != NULL || app->smoke_test) {
        request_free(request);
        return;
    }
    gboolean privileged = g_str_equal(request->argv[0], "/usr/bin/pkexec");
    gboolean session_operation = privileged && app->auth_required;
    gboolean editor_request = privileged && g_str_equal(request->argv[2], "profile") &&
        (g_str_equal(request->argv[3], "show") || g_str_equal(request->argv[3], "save") ||
         g_str_equal(request->argv[3], "create") || g_str_equal(request->argv[3], "delete"));
    if (editor_request && (request->editor_revision != app->editor_revision ||
        g_strcmp0(selected_profile(app, app->edit_profile), request->argv[g_str_equal(request->argv[3], "create") ? 5 : 4]) != 0)) {
        request_free(request);
        toast(app, "The selected profile changed. Choose a profile and try again.");
        return;
    }
    if (session_operation && (!administrator_ready(app) || app->session->next_request >= G_MAXINT32)) {
        request_free(request);
        toast(app, "Unlock OctoShield before making changes");
        return;
    }
    g_autoptr(GError) error = NULL;
    GSubprocess *process = session_operation ? NULL : g_subprocess_newv((const gchar *const *)request->argv,
                                           G_SUBPROCESS_FLAGS_STDIN_PIPE |
                                           G_SUBPROCESS_FLAGS_STDOUT_PIPE |
                                           G_SUBPROCESS_FLAGS_STDERR_PIPE, &error);
    if (!session_operation && process == NULL) {
        show_error(app, "Unable to start this operation", error->message);
        request_free(request);
        update_actions(app);
        return;
    }
    Operation *operation = g_new0(Operation, 1);
    operation->app = app;
    operation->process = process;
    operation->session_operation = session_operation;
    const gchar *const *args = (const gchar *const *)&request->argv[2];
    gsize count = g_strv_length(request->argv) - 2;
    if (!privileged && g_str_equal(args[0], "updates")) operation->inspection = RELEASE_INSPECTION;
    if (!privileged && g_str_equal(args[0], "containers")) {
        if (g_str_equal(args[1], "plan")) operation->inspection = CONTAINER_PLAN_INSPECTION;
        else operation->container_change = g_str_equal(args[1], "localize");
    }
    if (editor_request) {
        operation->profile_target = g_strdup(request->argv[4]);
        operation->editor_revision = app->editor_revision;
        operation->profile_create = g_str_equal(request->argv[3], "create");
        operation->profile_delete = g_str_equal(request->argv[3], "delete");
        if (g_str_equal(request->argv[3], "show")) operation->inspection = PROFILE_INSPECTION;
        operation->profile_save = g_str_equal(request->argv[3], "save");
    }
    if (privileged) {
        operation->status_refresh = g_str_equal(args[0], "inspect");
        if (request->changes) {
            guint changed = changed_private_resources(count, args);
            operation->firewall_change = (changed & ACCESS_INSPECTION) != 0;
            operation->connection_change = (changed & CONNECTIONS_INSPECTION) != 0;
            operation->privacy_save = count == 7 && g_str_equal(args[0], "connections") && g_str_equal(args[1], "save");
            operation->access_withdrawal = count == 4 && g_str_equal(args[0], "access") && g_str_equal(args[1], "revoke");
            operation->access_change = count >= 2 && g_str_equal(args[0], "access") &&
                (g_str_equal(args[1], "allow") || g_str_equal(args[1], "update") ||
                 (operation->access_withdrawal && access_revokes_edit(app, args[2], args[3])));
            if (operation->connection_change) {
                app->connections_loaded = FALSE;
                app->connections_checked_at = 0;
            }
        } else if (count >= 2 && g_str_equal(args[1], "list")) {
            if (g_str_equal(args[0], "access")) operation->inspection = ACCESS_INSPECTION;
            if (g_str_equal(args[0], "connections")) operation->inspection = CONNECTIONS_INSPECTION;
        } else if (count == 1 && g_str_equal(args[0], "backups")) {
            operation->inspection = ACTIVITY_INSPECTION;
            clear_list(app->history);
            gtk_label_set_text(app->history_note, "Reading private records…");
        } else if (count == 2 && g_str_equal(args[0], "usb") && g_str_equal(args[1], "devices")) {
            operation->inspection = USB_DEVICES_INSPECTION;
        } else if (count == 2 && g_str_equal(args[0], "usb") && g_str_equal(args[1], "saved")) {
            operation->inspection = USB_SAVED_INSPECTION;
            clear_list(app->usb_saved);
            gtk_label_set_text(app->usb_saved_summary, "Checking remembered approvals…");
        } else if (count >= 3 && g_str_equal(args[0], "diagnostics") && g_str_equal(args[1], "show")) {
            operation->inspection = DIAGNOSTICS_INSPECTION;
        }
    }
    operation->changes = request->changes;
    operation->automatic = request->automatic && !request->changes;
    operation->background = operation->automatic;
    operation->answers = session_operation ? app->session->input : g_subprocess_get_stdin_pipe(process);
    operation->title = g_strdup(request->title);
    operation->review = g_string_new(NULL);
    if (operation->inspection != NO_INSPECTION) {
        operation->data_output = g_string_new(NULL);
        /* Three older commands return JSON as a sequence of log records. */
        operation->structured_data = operation->inspection != PROFILE_INSPECTION &&
            operation->inspection != USB_DEVICES_INSPECTION && operation->inspection != RELEASE_INSPECTION;
    }
    if (operation->inspection == ACCESS_INSPECTION) {
        access_invalidate(app, "Inspecting the recorded assignment, current firewall and recovery options…");
        access_clear_rules(app);
        gtk_label_set_text(app->access_summary, "Inspecting saved and active permissions…");
    }
    if (operation->inspection == CONNECTIONS_INSPECTION) {
        app->connections_loaded = FALSE;
        gtk_label_set_text(app->privacy_summary, "Inspecting saved and active connection settings…");
    }
    operation->out = (Reader){operation, session_operation ? NULL : g_subprocess_get_stdout_pipe(process), g_byte_array_new(), TRUE, FALSE, FALSE};
    operation->err = (Reader){operation, session_operation ? NULL : g_subprocess_get_stderr_pipe(process), g_byte_array_new(), FALSE, FALSE, FALSE};
    app->operation = operation;
    if (request->changes && privileged) {
        gint64 now = g_get_real_time() / G_USEC_PER_SEC;
        if (g_str_equal(request->argv[2], "usb")) app->usb_status_not_before = now;
        else {
            app->status_not_before = now;
            if (g_str_equal(request->argv[2], "apply") && g_strcmp0(request->argv[3], "usb") == 0)
                app->usb_status_not_before = now;
        }
    }
    if (operation->inspection == PROFILE_INSPECTION) {
        gtk_label_set_text(app->editor_scope, "Loading saved preferences…");
        gtk_widget_set_visible(app->profile_fields, FALSE);
        gtk_label_set_text(app->profile_details, "");
        reset_profile_choices(app);
    }
    if (!operation->automatic) {
        clear_activity(app);
        append_log(app, request->title);
        if (request->impact != NULL) append_log(app, request->impact);
        if (!request->changes) append_log(app, "Read-only inspection.");
        app->progress_timer = g_timeout_add(400, show_progress, app);
    }
    update_actions(app);
    if (session_operation) {
        operation->request_id = ++app->session->next_request;
        g_autoptr(JsonBuilder) builder = json_builder_new();
        json_builder_begin_object(builder);
        json_builder_set_member_name(builder, "type"); json_builder_add_string_value(builder, "request");
        json_builder_set_member_name(builder, "id"); json_builder_add_int_value(builder, (gint64)operation->request_id);
        json_builder_set_member_name(builder, "args"); json_builder_begin_array(builder);
        for (guint i = 2; request->argv[i] != NULL; i++) json_builder_add_string_value(builder, request->argv[i]);
        json_builder_end_array(builder); json_builder_end_object(builder);
        if (!session_send(app->session, builder)) session_revoke(app, "Unable to submit the requested operation.");
    } else {
        read_next(&operation->out);
        read_next(&operation->err);
        g_subprocess_wait_async(process, NULL, process_waited, operation);
    }
    request_free(request);
}

static void session_maybe_finish(Session *session);
static void session_read_next(Session *session);

static void reset_profile_defaults(App *app)
{
    g_ptr_array_set_size(app->profile_ids, 0);
    static const char *const defaults[] = {"conference", "public", "office", "home"};
    for (gsize i = 0; i < G_N_ELEMENTS(defaults); i++)
        g_ptr_array_add(app->profile_ids, g_strdup(defaults[i]));
}

/* Drop the private models themselves. Hiding widgets alone would leave old
 * targets, tokens, selectable details and undo history in the next session. */
static void clear_private_state(App *app)
{
    app->alert_topic = app->review_focus = app->diagnostics_topic = NULL;
    *app->diagnostics_target = 0;
    g_clear_pointer(&app->alert_targets, g_strfreev);
    app->private_refresh = app->private_refresh_manual = 0;
    g_clear_handle_id(&app->private_refresh_idle, g_source_remove);
    clear_activity(app);
    /* Error and About windows can outlive the lock screen. Close only our
     * own transient dialogs, after all outstanding decisions were denied. */
    if (app->window != NULL) {
        GListModel *windows = gtk_window_get_toplevels();
        for (guint i = g_list_model_get_n_items(windows); i > 0; i--) {
            g_autoptr(GtkWindow) dialog = g_list_model_get_item(windows, i - 1);
            if (dialog != NULL && gtk_window_get_transient_for(dialog) == app->window &&
                (ADW_IS_MESSAGE_DIALOG(dialog) || ADW_IS_ABOUT_WINDOW(dialog))) gtk_window_destroy(dialog);
        }
    }
    if (app->pages == NULL) return;

    app->access_syncing = TRUE;
    app->editor_revision++;
    reset_profile_defaults(app);
    for (guint i = 0; i < app->profile_selectors->len; i++) {
        GtkDropDown *selector = g_ptr_array_index(app->profile_selectors, i);
        g_autoptr(GtkStringList) model = gtk_string_list_new(NULL);
        for (guint j = 0; j < app->profile_ids->len; j++)
            gtk_string_list_append(model, g_ptr_array_index(app->profile_ids, j));
        gtk_string_list_append(model, "Choose a profile…");
        gtk_drop_down_set_model(selector, G_LIST_MODEL(model));
        gtk_drop_down_set_selected(selector, app->profile_ids->len);
    }
    app->access_syncing = FALSE;
    show_editor(app, FALSE);
    gtk_check_button_set_active(app->transfer, FALSE);
    gtk_expander_set_expanded(app->create_group, FALSE);
    gtk_expander_set_expanded(app->assignments, FALSE);
    gtk_label_set_text(app->editor_title, "");
    gtk_label_set_text(app->editor_scope, "");
    render_profile_cards(app, NULL, NULL);
    GtkEditable *fields[] = {app->profile_name, app->access_ports,
                             app->access_source, app->access_interface};
    for (guint i = 0; i < G_N_ELEMENTS(fields); i++) {
        gboolean undo = gtk_editable_get_enable_undo(fields[i]);
        gtk_editable_set_enable_undo(fields[i], FALSE);
        gtk_editable_set_text(fields[i], "");
        gtk_editable_set_enable_undo(fields[i], undo);
    }
    app->access_profile_initialized = app->access_profile_invalid = FALSE;
    app->access_checked_at = app->connections_checked_at = 0;
    app->connections_loaded = app->connections_incomplete = FALSE;
    g_clear_pointer(&app->firewall_profile, g_free);
    g_clear_pointer(&app->access_network_identity, g_free);
    g_clear_pointer(&app->connection_data, json_array_unref);
    g_clear_pointer(&app->lan_options, g_ptr_array_unref);
    privacy_clear_draft(app);
    *app->privacy_cursor = *app->privacy_next_cursor = *app->privacy_runtime = 0;
    gtk_widget_set_visible(app->privacy_first, FALSE);
    gtk_widget_set_visible(app->privacy_next, FALSE);
    clear_list(app->privacy_findings);
    clear_list(app->history);
    gtk_label_set_text(app->history_note, "Refresh to inspect recent changes.");
    gtk_drop_down_set_model(app->privacy_connection, NULL);
    gtk_widget_set_visible(app->privacy_connect, FALSE);
    for (guint i = 0; i < 3; i++) adw_action_row_set_subtitle(app->privacy_rows[i], NULL);
    gtk_drop_down_set_model(app->access_network, NULL);
    gtk_drop_down_set_selected(app->privacy_autoconnect, 2);
    gtk_drop_down_set_selected(app->privacy_discovery, 2);
    gtk_drop_down_set_selected(app->privacy_mac, 2);
    gtk_widget_set_visible(app->privacy_mac_row, FALSE);
    gtk_label_set_text(app->privacy_summary, "Refresh to inspect saved connections.");
    gtk_label_set_text(app->privacy_source, "");
    adw_action_row_set_subtitle(ADW_ACTION_ROW(app->access_network_row), "");
    access_cancel_edit(NULL, app);
    access_clear_rules(app);
    access_invalidate(app, "Inspect the firewall to see its current state.");
    gtk_label_set_text(app->access_summary, "Refresh to inspect current permissions.");
    gtk_text_buffer_set_text(app->access_failure_log, "", 0);
    gtk_expander_set_expanded(app->access_failure, FALSE);
    gtk_widget_set_visible(GTK_WIDGET(app->access_failure), FALSE);

    g_clear_pointer(&app->container_plan, json_object_unref);
    app->container_apply = NULL;
    clear_list(app->diagnostics_findings);
    gtk_label_set_text(app->diagnostics_title, "Protection details");
    gtk_label_set_text(app->diagnostics_summary, "Inspect this computer to see current findings.");
    app->usb_inventory = FALSE;
    g_hash_table_remove_all(app->usb_requested);
    render_status(app, NULL);
    if (app->auth_required) render_usb_status(app, NULL);
    clear_list(app->usb_saved);
    gtk_label_set_text(app->usb_saved_summary, "");
}

static void session_revoke(App *app, const char *reason)
{
    Session *session = app->session;
    if (session != NULL && !session->closed) {
        gboolean awaiting_authentication = !session->ready && session->next_request == 0 && !session->exited;
        session->closed = TRUE;
        session->ready = FALSE;
        g_queue_clear_full(&session->writes, g_free);
        /* EOF revokes this app's authority. The broker finishes only an already
         * confirmed mutation and denies every pending/future confirmation. */
        if (session->writing == NULL) g_output_stream_close(session->input, NULL, NULL);
        /* pkexec does not consume this pipe while its authentication dialog is
         * pending. End that request too, but only before READY and before any
         * command could have been issued. Never signal an authorized operation.
         * If authorization raced ahead, the unused broker still sees EOF. */
        if (awaiting_authentication && session->process != NULL)
            g_subprocess_send_signal(session->process, SIGTERM);
    }
    if (app->operation != NULL) {
        app->operation->revoked = TRUE;
        close_answers(app->operation);
        g_string_truncate(app->operation->review, 0);
        if (app->operation->data_output != NULL) g_string_truncate(app->operation->data_output, 0);
        app->operation->waiting_confirmation = FALSE;
        octoshield_event_clear(&app->operation->deferred);
        if (app->confirmation != NULL) {
            AdwMessageDialog *dialog = app->confirmation;
            app->confirmation = NULL;
            gtk_window_close(GTK_WINDOW(dialog));
        }
    }
    app->usb_review_launch = FALSE;
    if (app->updates_window) gtk_widget_set_visible(GTK_WIDGET(app->updates_window), FALSE);
    g_clear_pointer(&app->pending_request, request_free);
    /* Closing invokes each dialog's safe close response and removes the
     * window. Emitting a response alone leaves the private content visible. */
    if (app->preview != NULL) gtk_window_close(GTK_WINDOW(app->preview));
    if (app->usb_prompt != NULL) gtk_window_close(GTK_WINDOW(app->usb_prompt));
    clear_private_state(app);
    if (app->access_status != NULL) gtk_label_set_text(app->access_status, reason);
    update_actions(app);
}

static void session_write_next(Session *session);

static void session_written(GObject *source, GAsyncResult *result, gpointer data)
{
    Session *session = data;
    g_autoptr(GError) error = NULL;
    if (!g_output_stream_write_all_finish(G_OUTPUT_STREAM(source), result, NULL, &error) && !session->closed)
        session_revoke(session->app, "The administrator connection closed. Unlock to continue.");
    g_clear_pointer(&session->writing, g_free);
    if (session->closed) {
        g_queue_clear_full(&session->writes, g_free);
        g_output_stream_close(session->input, NULL, NULL);
    } else session_write_next(session);
    session_maybe_finish(session);
}

static void session_write_next(Session *session)
{
    if (session->closed || session->writing != NULL || g_queue_is_empty(&session->writes)) return;
    session->writing = g_queue_pop_head(&session->writes);
    g_output_stream_write_all_async(session->input, session->writing, strlen(session->writing),
                                   G_PRIORITY_DEFAULT, NULL, session_written, session);
}

static gboolean session_send(Session *session, JsonBuilder *builder)
{
    if (session == NULL || !session->ready || session->closed || session->writes.length >= 4) return FALSE;
    g_autoptr(JsonNode) node = json_builder_get_root(builder);
    g_autoptr(JsonGenerator) generator = json_generator_new();
    json_generator_set_root(generator, node);
    g_autofree gchar *json = json_generator_to_data(generator, NULL);
    g_queue_push_tail(&session->writes, g_strconcat(json, "\n", NULL));
    session_write_next(session);
    return TRUE;
}

static gboolean session_integer(JsonObject *object, const char *name, gint64 *number)
{
    JsonNode *node = json_object_get_member(object, name);
    if (node == NULL || !JSON_NODE_HOLDS_VALUE(node) || json_node_get_value_type(node) != G_TYPE_INT64) return FALSE;
    *number = json_node_get_int(node);
    return TRUE;
}

static void session_event(Session *session)
{
    App *app = session->app;
    if (session->closed || app->session != session || app->shutting_down) return;
    g_autoptr(JsonParser) parser = json_parser_new();
    if (session->line->len == 0 || memchr(session->line->data, '\0', session->line->len) != NULL ||
        !json_parser_load_from_data(parser, (const char *)session->line->data, session->line->len, NULL)) {
        session_revoke(app, "Invalid administrator response. Unlock to start a new session."); return;
    }
    JsonNode *node = json_parser_get_root(parser);
    if (!JSON_NODE_HOLDS_OBJECT(node)) { session_revoke(app, "Invalid administrator response."); return; }
    JsonObject *object = json_node_get_object(node);
    JsonNode *type_node = json_object_get_member(object, "type");
    if (type_node == NULL || !JSON_NODE_HOLDS_VALUE(type_node) || json_node_get_value_type(type_node) != G_TYPE_STRING) {
        session_revoke(app, "Invalid administrator response."); return;
    }
    const char *type = json_node_get_string(type_node);
    if (g_str_equal(type, "ready")) {
        if (session->ready || !app->local_session_ready || app->suspending) {
            session_revoke(app, "Unable to verify the active desktop. Check your session and unlock again.");
            return;
        }
        session->ready = TRUE;
        app->usb_review_launch = FALSE;
        if (app->login_session != NULL) refresh_status(app);
        if (app->access_status != NULL) gtk_label_set_text(app->access_status, "Administrator session unlocked. Lock or close OctoShield to end it.");
        const char *page = gtk_stack_get_visible_child_name(app->pages);
        if (g_strcmp0(page, "office") == 0) app->private_refresh |= ACCESS_INSPECTION | CONNECTIONS_INSPECTION;
        if (g_strcmp0(page, "privacy") == 0) app->private_refresh |= CONNECTIONS_INSPECTION;
        if (g_strcmp0(page, "recovery") == 0) app->private_refresh |= ACTIVITY_INSPECTION;
        update_actions(app);
        if (app->pending_request != NULL) {
            Request *request = app->pending_request; app->pending_request = NULL;
            launch_request(request);
        } else {
            review_notification(app);
            maybe_prompt_usb(app);
        }
        return;
    }
    if (g_str_equal(type, "closed")) {
        session_revoke(app, "Administrator access ended. Unlock to continue. Devices remain protected by the current policy."); return;
    }
    gint64 request = 0;
    Operation *operation = app->operation;
    if (!session->ready || !session_integer(object, "request", &request) || request < 1 ||
        operation == NULL || !operation->session_operation || (guint64)request != operation->request_id) {
        session_revoke(app, "An administrator response did not match the active operation."); return;
    }
    if (g_str_equal(type, "finished")) {
        gint64 exit_code = -1;
        if (!session_integer(object, "exit_code", &exit_code) || exit_code < 0 || exit_code > 255) {
            session_revoke(app, "Invalid administrator completion result."); return;
        }
        operation->exited = TRUE;
        operation->exit_success = exit_code == 0;
        operation->exit_code = (int)exit_code;
        operation->out.eof = operation->err.eof = TRUE;
        operation_maybe_finish(operation);
        return;
    }
    if (g_str_equal(type, "stderr")) {
        JsonNode *text = json_object_get_member(object, "text");
        if (text != NULL && JSON_NODE_HOLDS_VALUE(text) && json_node_get_value_type(text) == G_TYPE_STRING) {
            g_autofree gchar *safe = octoshield_text_sanitize(json_node_get_string(text), -1);
            append_output(app, safe, TRUE);
        } else session_revoke(app, "Invalid administrator diagnostic output.");
        return;
    }
    g_byte_array_set_size(operation->out.line, 0);
    g_byte_array_append(operation->out.line, session->line->data, session->line->len);
    handle_line(&operation->out);
    g_byte_array_set_size(operation->out.line, 0);
}

static void session_read(GObject *source, GAsyncResult *result, gpointer data)
{
    Session *session = data;
    g_autoptr(GBytes) bytes = g_input_stream_read_bytes_finish(G_INPUT_STREAM(source), result, NULL);
    if (bytes == NULL || g_bytes_get_size(bytes) == 0) {
        session->eof = TRUE;
        if (!session->closed)
            session_revoke(session->app, session->ready ? "Administrator access ended. Select Unlock to continue." :
                           "Authentication did not complete. Select Unlock to try again.");
        session_maybe_finish(session);
        return;
    }
    gsize size = 0;
    const guint8 *buffer = g_bytes_get_data(bytes, &size);
    for (gsize i = 0; i < size; i++) {
        if (buffer[i] == '\n') {
            if (!session->closed) session_event(session);
            g_byte_array_set_size(session->line, 0);
        } else if (!session->closed) {
            if (session->line->len >= MAX_PROTOCOL_LINE)
                session_revoke(session->app, "An administrator response exceeded its safety limit.");
            else g_byte_array_append(session->line, &buffer[i], 1);
        }
    }
    session_read_next(session);
}

static void session_read_next(Session *session)
{
    g_input_stream_read_bytes_async(session->output, 4096, G_PRIORITY_DEFAULT, NULL, session_read, session);
}

static void session_maybe_finish(Session *session)
{
    if (!session->exited || !session->eof || session->writing != NULL) return;
    App *app = session->app;
    gboolean current = app->session == session;
    if (current) app->session = NULL;
    if (current && app->operation != NULL && app->operation->session_operation) {
        Operation *operation = app->operation;
        operation->protocol_failed = TRUE;
        operation->exited = TRUE;
        operation->out.eof = operation->err.eof = TRUE;
        operation_maybe_finish(operation);
    }
    g_queue_clear_full(&session->writes, g_free);
    g_byte_array_unref(session->line);
    g_object_unref(session->process);
    g_free(session);
    if (!app->shutting_down) { update_actions(app); maybe_prompt_usb(app); }
}

static void session_waited(GObject *source, GAsyncResult *result, gpointer data)
{
    Session *session = data;
    g_subprocess_wait_finish(G_SUBPROCESS(source), result, NULL);
    session->exited = TRUE;
    session_maybe_finish(session);
}

static void session_unlock(App *app)
{
    if (app->smoke_test || app->shutting_down || app->session != NULL || app->operation != NULL) return;
    if (!app->local_session_ready || app->suspending) {
        g_clear_pointer(&app->pending_request, request_free);
        login_check(app);
        return;
    }
    const char *const argv[] = {"/usr/bin/pkexec", "--disable-internal-agent", "/usr/libexec/octoshield-session", NULL};
    g_autoptr(GError) error = NULL;
    GSubprocess *process = g_subprocess_newv(argv, G_SUBPROCESS_FLAGS_STDIN_PIPE |
        G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_SILENCE, &error);
    if (process == NULL) {
        session_revoke(app, "Could not open system authentication. Check the PolicyKit installation and try again.");
        return;
    }
    Session *session = g_new0(Session, 1);
    session->app = app; session->process = process;
    session->input = g_subprocess_get_stdin_pipe(process);
    session->output = g_subprocess_get_stdout_pipe(process);
    session->line = g_byte_array_new();
    app->session = session;
    gtk_label_set_text(app->access_status, "Waiting for system authentication. Choose an administrator account in the Ubuntu dialog.");
    session_read_next(session);
    g_subprocess_wait_async(process, NULL, session_waited, session);
    update_actions(app);
}

static void unlock_clicked(GtkButton *button, gpointer data)
{
    (void)button;
    App *app = data;
    if (app->session == NULL) session_unlock(app);
    else if (!app->session->closed)
        session_revoke(app, app->session->ready ? "OctoShield is locked. Select Unlock to start a new session." :
                       "Authentication cancelled. Select Unlock to try again.");
}

static gboolean login_boolean(GDBusProxy *proxy, const char *name)
{
    g_autoptr(GVariant) value = g_dbus_proxy_get_cached_property(proxy, name);
    return value != NULL && g_variant_is_of_type(value, G_VARIANT_TYPE_BOOLEAN) && g_variant_get_boolean(value);
}

static void login_changed(GDBusProxy *proxy, GVariant *changed, const gchar *const *invalidated, gpointer data)
{
    (void)changed; (void)invalidated;
    App *app = data;
    if (app->shutting_down || app->suspending || app->login_session != proxy) return;
    gboolean was_ready = app->local_session_ready;
    g_autoptr(GVariant) remote = g_dbus_proxy_get_cached_property(proxy, "Remote");
    g_autoptr(GVariant) locked = g_dbus_proxy_get_cached_property(proxy, "LockedHint");
    g_autoptr(GVariant) type = g_dbus_proxy_get_cached_property(proxy, "Type");
    g_autoptr(GVariant) user = g_dbus_proxy_get_cached_property(proxy, "User");
    guint uid = G_MAXUINT;
    if (user != NULL && g_variant_is_of_type(user, G_VARIANT_TYPE("(uo)"))) g_variant_get_child(user, 0, "u", &uid);
    g_autofree gchar *owner = g_dbus_proxy_get_name_owner(proxy);
    app->local_session_ready = owner != NULL && remote != NULL && locked != NULL && type != NULL &&
        g_variant_is_of_type(remote, G_VARIANT_TYPE_BOOLEAN) && g_variant_is_of_type(locked, G_VARIANT_TYPE_BOOLEAN) &&
        g_variant_is_of_type(type, G_VARIANT_TYPE_STRING) && login_boolean(proxy, "Active") &&
        !g_variant_get_boolean(remote) && !g_variant_get_boolean(locked) && uid == getuid() &&
        (g_str_equal(g_variant_get_string(type, NULL), "wayland") || g_str_equal(g_variant_get_string(type, NULL), "x11"));
    if (!app->local_session_ready) session_revoke(app, "Your desktop session is inactive or locked. Unlock OctoShield after returning.");
    else if (!was_ready) {
        gtk_label_set_text(app->access_status, "Unlock once with an administrator account to manage protection in this window.");
        update_actions(app);
        maybe_prompt_usb(app);
    }
}

static void login_owner_changed(GObject *object, GParamSpec *property, gpointer data)
{
    (void)property;
    login_changed(G_DBUS_PROXY(object), NULL, NULL, data);
}

typedef struct {
    App *app;
    guint generation;
    GPtrArray *matches;
    guint pending;
    gboolean failed;
} LoginDiscovery;

typedef struct {
    LoginDiscovery *discovery;
    gchar *path;
} LoginCandidate;

/* A reply started before suspend, logout or close cannot re-enable Unlock. */
static gboolean login_current(LoginDiscovery *discovery)
{
    App *app = discovery->app;
    return !app->shutting_down && !app->suspending && discovery->generation == app->login_generation;
}

static void login_finished(LoginDiscovery *discovery)
{
    App *app = discovery->app;
    if (login_current(discovery)) {
        app->checking_login = FALSE;
        if (app->login_session == NULL)
            session_revoke(app, "Could not verify this local desktop. Return to an unlocked Ubuntu session and check again.");
        else login_changed(app->login_session, NULL, NULL, app);
    }
    g_clear_pointer(&discovery->matches, g_ptr_array_unref);
    g_free(discovery);
}

static void login_proxy_ready(GObject *source, GAsyncResult *result, gpointer data)
{
    (void)source;
    LoginDiscovery *discovery = data;
    App *app = discovery->app;
    g_autoptr(GDBusProxy) proxy = g_dbus_proxy_new_finish(result, NULL);
    if (proxy != NULL && login_current(discovery)) {
        app->login_session = g_steal_pointer(&proxy);
        g_signal_connect(app->login_session, "g-properties-changed", G_CALLBACK(login_changed), app);
        g_signal_connect(app->login_session, "notify::g-name-owner", G_CALLBACK(login_owner_changed), app);
    }
    login_finished(discovery);
}

static void login_watch(LoginDiscovery *discovery, const char *path)
{
    g_dbus_proxy_new(discovery->app->login_bus, G_DBUS_PROXY_FLAGS_DO_NOT_AUTO_START,
                     NULL, "org.freedesktop.login1", path, "org.freedesktop.login1.Session",
                     NULL, login_proxy_ready, discovery);
}

static gboolean login_properties_readable(GVariant *properties)
{
    gboolean active, remote, locked;
    const char *type, *path;
    guint uid;
    return g_variant_lookup(properties, "Active", "b", &active) &&
        g_variant_lookup(properties, "Remote", "b", &remote) &&
        g_variant_lookup(properties, "LockedHint", "b", &locked) &&
        g_variant_lookup(properties, "Type", "&s", &type) &&
        g_variant_lookup(properties, "User", "(u&o)", &uid, &path);
}

static gboolean login_properties_eligible(GVariant *properties)
{
    gboolean active = FALSE, remote = TRUE, locked = TRUE;
    const char *type = NULL, *user_path = NULL;
    guint uid = G_MAXUINT;
    return g_variant_lookup(properties, "Active", "b", &active) && active &&
        g_variant_lookup(properties, "Remote", "b", &remote) && !remote &&
        g_variant_lookup(properties, "LockedHint", "b", &locked) && !locked &&
        g_variant_lookup(properties, "Type", "&s", &type) &&
        (g_str_equal(type, "wayland") || g_str_equal(type, "x11")) &&
        g_variant_lookup(properties, "User", "(u&o)", &uid, &user_path) && uid == getuid();
}

static void login_candidate_ready(GObject *source, GAsyncResult *result, gpointer data)
{
    LoginCandidate *candidate = data;
    LoginDiscovery *discovery = candidate->discovery;
    g_autoptr(GVariant) response = g_dbus_connection_call_finish(G_DBUS_CONNECTION(source), result, NULL);
    if (response != NULL) {
        g_autoptr(GVariant) properties = NULL;
        g_variant_get(response, "(@a{sv})", &properties);
        if (!login_properties_readable(properties)) discovery->failed = TRUE;
        else if (login_properties_eligible(properties)) g_ptr_array_add(discovery->matches, g_strdup(candidate->path));
    } else discovery->failed = TRUE;
    g_free(candidate->path); g_free(candidate);
    if (--discovery->pending != 0) return;
    if (!discovery->failed && discovery->matches->len == 1 && login_current(discovery))
        login_watch(discovery, g_ptr_array_index(discovery->matches, 0));
    else login_finished(discovery);
}

static void login_sessions_listed(GObject *source, GAsyncResult *result, gpointer data)
{
    LoginDiscovery *discovery = data;
    g_autoptr(GVariant) response = g_dbus_connection_call_finish(G_DBUS_CONNECTION(source), result, NULL);
    if (response == NULL || !login_current(discovery)) { login_finished(discovery); return; }
    g_autoptr(GVariant) sessions = NULL;
    g_variant_get(response, "(@a(susso))", &sessions);
    if (g_variant_n_children(sessions) > 128) { login_finished(discovery); return; }
    discovery->matches = g_ptr_array_new_with_free_func(g_free);
    GVariantIter iterator;
    g_variant_iter_init(&iterator, sessions);
    const char *id, *user, *seat, *path;
    guint uid;
    while (g_variant_iter_next(&iterator, "(&su&s&s&o)", &id, &uid, &user, &seat, &path)) {
        if (uid != getuid()) continue;
        LoginCandidate *candidate = g_new0(LoginCandidate, 1);
        candidate->discovery = discovery; candidate->path = g_strdup(path);
        discovery->pending++;
        g_dbus_connection_call(G_DBUS_CONNECTION(source), "org.freedesktop.login1", path,
            "org.freedesktop.DBus.Properties", "GetAll", g_variant_new("(s)", "org.freedesktop.login1.Session"),
            G_VARIANT_TYPE("(a{sv})"), G_DBUS_CALL_FLAGS_NO_AUTO_START, 1500, NULL, login_candidate_ready, candidate);
    }
    if (discovery->pending == 0) login_finished(discovery);
}

static void login_session_found(GObject *source, GAsyncResult *result, gpointer data)
{
    LoginDiscovery *discovery = data;
    g_autoptr(GError) error = NULL;
    g_autoptr(GVariant) response = g_dbus_connection_call_finish(G_DBUS_CONNECTION(source), result, &error);
    if (!login_current(discovery)) { login_finished(discovery); return; }
    if (response == NULL) {
        g_autofree gchar *remote = error != NULL ? g_dbus_error_get_remote_error(error) : NULL;
        if (g_strcmp0(remote, "org.freedesktop.login1.NoSessionForPID") == 0)
            g_dbus_connection_call(G_DBUS_CONNECTION(source), "org.freedesktop.login1", "/org/freedesktop/login1",
                "org.freedesktop.login1.Manager", "ListSessions", NULL, G_VARIANT_TYPE("(a(susso))"),
                G_DBUS_CALL_FLAGS_NO_AUTO_START, 1500, NULL, login_sessions_listed, discovery);
        else login_finished(discovery);
        return;
    }
    const char *path = NULL;
    g_variant_get(response, "(&o)", &path);
    login_watch(discovery, path);
}

static void login_invalidate(App *app)
{
    app->login_generation++;
    app->local_session_ready = FALSE;
    app->checking_login = FALSE;
    if (app->login_session != NULL) {
        g_signal_handlers_disconnect_by_data(app->login_session, app);
        g_clear_object(&app->login_session);
    }
}

static void login_signal(GDBusConnection *connection, const gchar *sender, const gchar *path,
                         const gchar *interface, const gchar *signal_name, GVariant *parameters, gpointer data)
{
    (void)connection; (void)sender; (void)path; (void)interface;
    App *app = data;
    if (app->shutting_down) return;
    if (g_str_equal(signal_name, "SessionRemoved") && g_variant_is_of_type(parameters, G_VARIANT_TYPE("(so)"))) {
        const char *removed;
        g_variant_get_child(parameters, 1, "&o", &removed);
        if (app->login_session == NULL || !g_str_equal(removed, g_dbus_proxy_get_object_path(app->login_session))) return;
        login_invalidate(app);
        session_revoke(app, "The local desktop session ended. Sign in again before unlocking.");
    } else if (g_str_equal(signal_name, "PrepareForSleep") && g_variant_is_of_type(parameters, G_VARIANT_TYPE("(b)"))) {
        g_variant_get(parameters, "(b)", &app->suspending);
        login_invalidate(app);
        session_revoke(app, "Desktop access paused. Unlock OctoShield after returning.");
        if (!app->suspending) login_check(app);
    }
}

static void login_bus_ready(GObject *source, GAsyncResult *result, gpointer data)
{
    (void)source;
    LoginDiscovery *discovery = data;
    App *app = discovery->app;
    g_autoptr(GDBusConnection) connection = g_bus_get_finish(result, NULL);
    if (connection == NULL || !login_current(discovery)) { login_finished(discovery); return; }
    if (app->login_bus == NULL) {
        app->login_bus = g_object_ref(connection);
        app->sleep_watch = g_dbus_connection_signal_subscribe(connection, "org.freedesktop.login1",
            "org.freedesktop.login1.Manager", "PrepareForSleep", "/org/freedesktop/login1", NULL,
            G_DBUS_SIGNAL_FLAGS_NONE, login_signal, app, NULL);
        app->logout_watch = g_dbus_connection_signal_subscribe(connection, "org.freedesktop.login1",
            "org.freedesktop.login1.Manager", "SessionRemoved", "/org/freedesktop/login1", NULL,
            G_DBUS_SIGNAL_FLAGS_NONE, login_signal, app, NULL);
    }
    g_dbus_connection_call(connection, "org.freedesktop.login1", "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager", "GetSessionByPID", g_variant_new("(u)", (guint)getpid()),
        G_VARIANT_TYPE("(o)"), G_DBUS_CALL_FLAGS_NO_AUTO_START, 1500, NULL, login_session_found, discovery);
}

static void login_check(App *app)
{
    if (app->checking_login || app->suspending || app->shutting_down || (app->session != NULL && !app->session->closed)) return;
    login_invalidate(app);
    app->checking_login = TRUE;
    LoginDiscovery *discovery = g_new0(LoginDiscovery, 1);
    discovery->app = app;
    discovery->generation = app->login_generation;
    update_actions(app);
    g_bus_get(G_BUS_TYPE_SYSTEM, NULL, login_bus_ready, discovery);
}

static void preview_response(AdwMessageDialog *dialog, const char *response, gpointer data)
{
    Request *request = data;
    App *app = request->app;
    gboolean current = app->preview == dialog;
    if (current) app->preview = NULL;
    if (current && !app->shutting_down && administrator_ready(app) && g_str_equal(response, "continue"))
        launch_request(request);
    else
        request_free(request);
    update_actions(app);
}

static void start_action_full(App *app, const char *title, const char *impact, gboolean privileged,
                              gboolean changes, gsize argc, const char *const *args, gboolean automatic)
{
    if (app->operation != NULL || app->preview != NULL || app->smoke_test) {
        toast(app, "Finish the current operation before starting another");
        return;
    }
    g_autoptr(GError) error = NULL;
    GStrv argv = octoshield_action_argv(privileged, argc, args, &error);
    if (argv == NULL) {
        show_error(app, "Check the entered values", error->message);
        return;
    }
    Request *request = g_new0(Request, 1);
    request->app = app;
    request->title = g_strdup(title);
    request->impact = g_strdup(impact);
    request->argv = argv;
    request->editor_revision = app->editor_revision;
    request->changes = changes;
    request->automatic = automatic;
    if (!administrator_ready(app)) {
        if (app->pending_request != NULL) request_free(app->pending_request);
        app->pending_request = request;
        session_unlock(app);
        return;
    }
    /* The helper, GNOME and Compose actions present a concrete plan before mutation. */
    if (!changes || privileged || (argc == 2 && g_str_equal(args[0], "desktop")) ||
        (argc >= 2 && g_str_equal(args[0], "containers") && g_str_equal(args[1], "localize"))) {
        launch_request(request);
        return;
    }
    GtkWidget *dialog = adw_message_dialog_new(app->window, title, impact);
    adw_message_dialog_add_responses(ADW_MESSAGE_DIALOG(dialog), "cancel", "Cancel", "continue", "Apply", NULL);
    adw_message_dialog_set_response_appearance(ADW_MESSAGE_DIALOG(dialog), "continue", ADW_RESPONSE_SUGGESTED);
    adw_message_dialog_set_default_response(ADW_MESSAGE_DIALOG(dialog), "cancel");
    adw_message_dialog_set_close_response(ADW_MESSAGE_DIALOG(dialog), "cancel");
    app->preview = ADW_MESSAGE_DIALOG(dialog);
    g_signal_connect(dialog, "response", G_CALLBACK(preview_response), request);
    update_actions(app);
    gtk_window_present(GTK_WINDOW(dialog));
}

static void start_action(App *app, const char *title, const char *impact, gboolean privileged,
                         gboolean changes, gsize argc, const char *const *args)
{
    start_action_full(app, title, impact, privileged, changes, argc, args, FALSE);
}

static void fixed_action_clicked(GtkButton *button, gpointer data)
{
    (void)button;
    Binding *binding = data;
    const Action *action = binding->action;
    gsize count = 0;
    while (action->args[count] != NULL)
        count++;
    if (action == find_action("update-check")) {
        release_reset(binding->app, "Checking official releases…");
        start_action_full(binding->app, action->title, NULL, FALSE, FALSE, count, action->args, TRUE);
        if (!binding->app->operation)
            release_reset(binding->app, "Could not start the release check. Please retry.");
        return;
    }
    start_action(binding->app, action->title, action->impact, action->privileged,
                 action->changes, count, action->args);
}

static void start_service_clicked(GtkButton *button, gpointer data)
{
    static const char *units[] = {"ssh.service", "avahi-daemon.service", "bluetooth.service", "cups.service"};
    GtkDropDown *service = g_object_get_data(G_OBJECT(button), "service");
    guint index = gtk_drop_down_get_selected(service);
    if (index >= G_N_ELEMENTS(units)) return;
    const char *args[] = {"office", "service", units[index]};
    g_autofree gchar *impact = g_strdup_printf("Unmask, enable and start %s and its related activation units. Granting firewall access is a separate decision.", units[index]);
    start_action(data, "Enable and start a service", impact, TRUE, TRUE, G_N_ELEMENTS(args), args);
}

static void update_actions(App *app)
{
    gboolean enabled = administrator_ready(app) && app->operation == NULL && app->preview == NULL && app->usb_prompt == NULL && !app->smoke_test;
    for (guint i = 0; i < app->operation_widgets->len; i++)
        gtk_widget_set_sensitive(g_ptr_array_index(app->operation_widgets, i), enabled);
    if (app->history != NULL) gtk_widget_set_sensitive(GTK_WIDGET(app->history), enabled);
    if (app->usb_devices != NULL) gtk_widget_set_sensitive(GTK_WIDGET(app->usb_devices), enabled);
    if (app->usb_saved != NULL) gtk_widget_set_sensitive(GTK_WIDGET(app->usb_saved), enabled);
    access_update_actions(app, enabled);
    privacy_actions(app, enabled);
    profile_actions(app);
    if (app->diagnostics_findings != NULL) gtk_widget_set_sensitive(GTK_WIDGET(app->diagnostics_findings), enabled);
    if (app->activity_button != NULL)
        gtk_widget_set_sensitive(app->activity_button, enabled);
    if (app->access_pages != NULL) gtk_stack_set_visible_child_name(app->access_pages, administrator_ready(app) || app->smoke_test ? "application" : "locked");
    gboolean authenticating = app->session != NULL && !app->session->closed && !app->session->ready;
    if (app->unlock != NULL)
        gtk_widget_set_sensitive(GTK_WIDGET(app->unlock), administrator_ready(app) && !app->smoke_test);
    if (app->unlock_primary != NULL) {
        gboolean available = !app->shutting_down && !app->suspending && !app->checking_login &&
            (authenticating || (app->session == NULL && app->operation == NULL));
        gtk_button_set_label(app->unlock_primary, authenticating ? "Cancel" :
                             app->checking_login ? "Checking session…" :
                             app->local_session_ready ? "Unlock" : "Check again");
        gtk_widget_set_sensitive(GTK_WIDGET(app->unlock_primary), available && !app->smoke_test);
    }
    if (enabled && app->private_refresh == 0 && app->review_focus != NULL) focus_reviewed_row(app);
    if (enabled && app->private_refresh != 0 && app->private_refresh_idle == 0 && !app->shutting_down)
        app->private_refresh_idle = g_idle_add(refresh_private, app);
}

static GtkWidget *action_button(App *app, const char *id, const char *label, gboolean suggested)
{
    GtkWidget *button = gtk_button_new_with_label(label);
    gtk_widget_set_valign(button, GTK_ALIGN_CENTER);
    if (suggested)
        gtk_widget_add_css_class(button, "suggested-action");
    Binding *binding = g_new0(Binding, 1);
    binding->app = app;
    binding->action = find_action(id);
    g_object_set_data_full(G_OBJECT(button), "binding", binding, g_free);
    g_signal_connect(button, "clicked", G_CALLBACK(fixed_action_clicked), binding);
    g_ptr_array_add(app->operation_widgets, button);
    return button;
}

static GtkWidget *action_row(App *app, const char *id, const char *button_label, const char *icon)
{
    const Action *action = find_action(id);
    GtkWidget *row = adw_action_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), action->title);
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row), FALSE);
    adw_action_row_set_subtitle(ADW_ACTION_ROW(row), action->description);
    adw_action_row_set_subtitle_lines(ADW_ACTION_ROW(row), 2);
    if (icon != NULL) {
        GtkWidget *image = gtk_image_new_from_icon_name(icon);
        gtk_widget_set_valign(image, GTK_ALIGN_CENTER);
        gtk_widget_add_css_class(image, "shield-tile");
        adw_action_row_add_prefix(ADW_ACTION_ROW(row), image);
    }
    GtkWidget *button = action_button(app, id, button_label, FALSE);
    adw_action_row_add_suffix(ADW_ACTION_ROW(row), button);
    adw_action_row_set_activatable_widget(ADW_ACTION_ROW(row), button);
    return row;
}

static GtkWidget *group_new(GtkWidget *page, const char *title, const char *description)
{
    GtkWidget *group = adw_preferences_group_new();
    /* Adwaita renders group headings and descriptions as markup internally,
     * unlike our explicitly plain-text action rows. Escape every value here
     * so punctuation and future dynamic descriptions remain literal text. */
    g_autofree gchar *safe_title = g_markup_escape_text(title, -1);
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(group), safe_title);
    if (description != NULL) {
        g_autofree gchar *safe_description = g_markup_escape_text(description, -1);
        adw_preferences_group_set_description(ADW_PREFERENCES_GROUP(group), safe_description);
    }
    gtk_box_append(GTK_BOX(page), group);
    return group;
}

static void group_add(GtkWidget *group, GtkWidget *row)
{
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(group), row);
}

static GtkWidget *text_label(const char *text, const char *css_class)
{
    GtkWidget *label = gtk_label_new(text);
    gtk_label_set_wrap(GTK_LABEL(label), TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(label), PANGO_WRAP_WORD_CHAR);
    gtk_label_set_xalign(GTK_LABEL(label), 0.0f);
    if (css_class != NULL)
        gtk_widget_add_css_class(label, css_class);
    return label;
}

static GtkWidget *page_new(App *app, const char *name, const char *title, const char *subtitle)
{
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 24);
    gtk_widget_set_margin_top(box, 24);
    gtk_widget_set_margin_bottom(box, 28);
    gtk_widget_set_margin_start(box, 22);
    gtk_widget_set_margin_end(box, 22);
    GtkWidget *heading = gtk_box_new(GTK_ORIENTATION_VERTICAL, 7);
    gtk_box_append(GTK_BOX(heading), text_label(title, "title-1"));
    gtk_box_append(GTK_BOX(heading), text_label(subtitle, "dim-label"));
    gtk_box_append(GTK_BOX(box), heading);
    GtkWidget *clamp = adw_clamp_new();
    adw_clamp_set_maximum_size(ADW_CLAMP(clamp), 960);
    adw_clamp_set_tightening_threshold(ADW_CLAMP(clamp), 700);
    adw_clamp_set_child(ADW_CLAMP(clamp), box);
    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), clamp);
    gtk_stack_add_named(app->pages, scroll, name);
    gtk_stack_page_set_title(gtk_stack_get_page(app->pages, scroll), title);
    return box;
}

static GtkWidget *input_row(GtkWidget *group, const char *title)
{
    GtkWidget *row = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), title);
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row), FALSE);
    adw_entry_row_set_input_purpose(ADW_ENTRY_ROW(row), GTK_INPUT_PURPOSE_FREE_FORM);
    group_add(group, row);
    return row;
}

static void choice_label_setup(GtkSignalListItemFactory *factory, GtkListItem *item, gpointer data)
{
    (void)factory; (void)data;
    GtkWidget *label = gtk_label_new(NULL);
    gtk_label_set_ellipsize(GTK_LABEL(label), PANGO_ELLIPSIZE_END);
    gtk_label_set_max_width_chars(GTK_LABEL(label), 28);
    gtk_label_set_xalign(GTK_LABEL(label), 0.0f);
    gtk_list_item_set_child(item, label);
}

static void choice_label_bind(GtkSignalListItemFactory *factory, GtkListItem *item, gpointer data)
{
    (void)factory; (void)data;
    GtkStringObject *object = GTK_STRING_OBJECT(gtk_list_item_get_item(item));
    GtkWidget *label = gtk_list_item_get_child(item);
    gtk_label_set_text(GTK_LABEL(label), gtk_string_object_get_string(object));
    gtk_widget_set_tooltip_text(label, gtk_string_object_get_string(object));
}

static void bound_dropdown(GtkDropDown *choice)
{
    GtkListItemFactory *factory = gtk_signal_list_item_factory_new();
    g_signal_connect(factory, "setup", G_CALLBACK(choice_label_setup), NULL);
    g_signal_connect(factory, "bind", G_CALLBACK(choice_label_bind), NULL);
    gtk_drop_down_set_factory(choice, factory); gtk_drop_down_set_list_factory(choice, factory);
    g_object_unref(factory);
}

static GtkWidget *control_row(const char *title, const char *subtitle, GtkWidget *control)
{
    GtkWidget *row = adw_action_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), title);
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row), FALSE);
    if (subtitle != NULL)
        adw_action_row_set_subtitle(ADW_ACTION_ROW(row), subtitle);
    gtk_widget_set_valign(control, GTK_ALIGN_CENTER);
    adw_action_row_add_suffix(ADW_ACTION_ROW(row), control);
    return row;
}

static void accounts_waited(GObject *source, GAsyncResult *result, gpointer data)
{
    (void)data;
    g_subprocess_wait_finish(G_SUBPROCESS(source), result, NULL);
    g_object_unref(source);
}

static void accounts_clicked(GtkButton *button, gpointer data)
{
    (void)button;
    App *app = data;
    g_autoptr(GError) error = NULL;
    GSubprocess *process = g_subprocess_newv(accounts_argv, G_SUBPROCESS_FLAGS_NONE, &error);
    if (process == NULL)
        show_error(app, "Unable to open GNOME Accounts", error->message);
    else
        g_subprocess_wait_async(process, NULL, accounts_waited, NULL);
}

static void select_page(App *app, const char *name);

static gboolean about_link(AdwAboutWindow *window, const char *uri, gpointer data)
{
    if (!g_str_equal(uri, "octoshield:updates")) return FALSE;
    App *app = data;
    gtk_window_close(GTK_WINDOW(window));
    if (administrator_ready(app)) {
        gtk_window_present(app->updates_window);
        gtk_widget_grab_focus(app->update_check);
    }
    return TRUE;
}

static GtkWidget *about_window(App *app)
{
    static const char *developers[] = {"Vast Development Method", NULL};
    GtkWidget *about = adw_about_window_new();
    gtk_window_set_transient_for(GTK_WINDOW(about), app->window);
    gtk_window_set_modal(GTK_WINDOW(about), TRUE);
    adw_about_window_set_application_name(ADW_ABOUT_WINDOW(about), "OctoShield");
    adw_about_window_set_application_icon(ADW_ABOUT_WINDOW(about), OCTOSHIELD_APPLICATION_ID);
    adw_about_window_set_developer_name(ADW_ABOUT_WINDOW(about), "Vast Development Method");
    adw_about_window_set_developers(ADW_ABOUT_WINDOW(about), developers);
    gtk_window_set_destroy_with_parent(GTK_WINDOW(about), TRUE);
    adw_about_window_set_support_url(ADW_ABOUT_WINDOW(about), "https://github.com/octoleo/octoshield/issues");
    adw_about_window_add_link(ADW_ABOUT_WINDOW(about), "Application updates", "octoshield:updates");
    g_signal_connect(about, "activate-link", G_CALLBACK(about_link), app);
    adw_about_window_set_version(ADW_ABOUT_WINDOW(about), OCTOSHIELD_VERSION);
    adw_about_window_set_website(ADW_ABOUT_WINDOW(about), "https://www.vdm.io");
    adw_about_window_set_comments(ADW_ABOUT_WINDOW(about), "Laptop protection for Ubuntu and GNOME.\nPart of the Octoleo suite.");
    adw_about_window_set_license_type(ADW_ABOUT_WINDOW(about), GTK_LICENSE_APACHE_2_0);
    adw_about_window_set_copyright(ADW_ABOUT_WINDOW(about), "© 2026 Vast Development Method");
    return about;
}

static void about_clicked(GtkButton *button, gpointer data)
{
    (void)button;
    gtk_window_present(GTK_WINDOW(about_window(data)));
}

typedef struct {
    const char *section;
    const char *key;
    AdwActionRow *row;
    GtkLabel *badge;
    GtkImage *icon;
    GtkButton *review;
    gboolean issue;
} StatusRow;

typedef enum {
    PROFILE_APPLY, PROFILE_RESTORE, PROFILE_CREATE, PROFILE_DELETE,
    PROFILE_ENROLL
} ProfileCommand;

typedef struct {
    App *app;
    ProfileCommand command;
    const char *control;
    GtkDropDown *profile;
} ProfileBinding;

static JsonObject *object_member(JsonObject *object, const char *name)
{
    JsonNode *node = object != NULL ? json_object_get_member(object, name) : NULL;
    return node != NULL && JSON_NODE_HOLDS_OBJECT(node) ? json_node_get_object(node) : NULL;
}

static const char *string_member(JsonObject *object, const char *name, const char *fallback)
{
    JsonNode *node = object != NULL ? json_object_get_member(object, name) : NULL;
    return node != NULL && JSON_NODE_HOLDS_VALUE(node) && json_node_get_value_type(node) == G_TYPE_STRING ? json_node_get_string(node) : fallback;
}

static JsonArray *array_member(JsonObject *object, const char *name)
{
    JsonNode *node = object != NULL ? json_object_get_member(object, name) : NULL;
    return node != NULL && JSON_NODE_HOLDS_ARRAY(node) ? json_node_get_array(node) : NULL;
}

static const char *selected_profile(App *app, GtkDropDown *selector)
{
    guint index = gtk_drop_down_get_selected(selector);
    return index < app->profile_ids->len ? g_ptr_array_index(app->profile_ids, index) : NULL;
}

static const char *const profile_settings[][2] = {
    {"network.autoconnect", "Trusted automatic connections"}, {"network.discovery", "Local network discovery"},
    {"services.bluetooth", "Bluetooth"}, {"services.printing", "Printing"}, {"services.ssh", "Incoming SSH"},
    {"services.discovery", "Local discovery service"}, {"services.samba", "File sharing"},
    {"services.remote_desktop", "System remote desktop"}, {"monitor.enabled", "Security event monitoring"}
};

static const char *preference_value(GtkDropDown *choice, const char *key)
{
    static const char *const services[] = {"enabled", "disabled", "baseline"};
    static const char *const flags[] = {"true", "false"};
    guint n = gtk_drop_down_get_selected(choice);
    if (g_str_has_prefix(key, "services.")) return n < G_N_ELEMENTS(services) ? services[n] : NULL;
    return n < G_N_ELEMENTS(flags) ? flags[n] : NULL;
}

static gboolean profile_removable(App *app, const char *id)
{
    if (!octoshield_custom_profile_id(id) || app->profile_ids->len < 2 || g_strcmp0(id, app->active_profile) == 0)
        return FALSE;
    static const char *const controls[] = {"firewall", "usb", "network", "services", "monitor"};
    for (guint i = 0; i < G_N_ELEMENTS(controls); i++)
        if (g_strcmp0(id, string_member(app->profile_assignments, controls[i], NULL)) == 0) return FALSE;
    return TRUE;
}

/* Widget order is presentation only. Use each authenticated field once. */
static gboolean preference_order(App *app, JsonArray *fields)
{
    g_object_set_data(G_OBJECT(app->profile_save), "fields", NULL);
    if (!fields || json_array_get_length(fields) != g_hash_table_size(app->setting_choices)) return FALSE;
    g_auto(GStrv) keys = g_new0(gchar *, json_array_get_length(fields) + 1);
    for (guint i = 0; i < json_array_get_length(fields); i++) {
        JsonNode *node = json_array_get_element(fields, i);
        if (!JSON_NODE_HOLDS_VALUE(node) || json_node_get_value_type(node) != G_TYPE_STRING) return FALSE;
        const char *key = json_node_get_string(node);
        if (!g_hash_table_contains(app->setting_choices, key) || g_strv_contains((const char *const *)keys, key)) return FALSE;
        keys[i] = g_strdup(key);
    }
    g_object_set_data_full(G_OBJECT(app->profile_save), "fields", g_steal_pointer(&keys), (GDestroyNotify)g_strfreev);
    return TRUE;
}

static gboolean preference_values(App *app, GString *before, GString *after)
{
    GStrv fields = g_object_get_data(G_OBJECT(app->profile_save), "fields");
    if (!fields) return FALSE;
    for (guint i = 0; fields[i]; i++) {
        GtkDropDown *choice = g_hash_table_lookup(app->setting_choices, fields[i]);
        const char *old = g_object_get_data(G_OBJECT(choice), "saved-value");
        const char *value = preference_value(choice, fields[i]);
        if (old == NULL || value == NULL) return FALSE;
        g_string_append_printf(before, "%s%s", i ? "," : "", old);
        g_string_append_printf(after, "%s%s", i ? "," : "", value);
    }
    return !g_string_equal(before, after);
}

static void preference_changed(App *app)
{
    if (app->profile_save == NULL) return;
    g_autoptr(GString) before = g_string_new(NULL);
    g_autoptr(GString) after = g_string_new(NULL);
    app->profile_dirty = preference_values(app, before, after);
    gtk_widget_set_sensitive(app->profile_save, app->profile_dirty && app->operation == NULL && app->preview == NULL);
}

static void save_preferences(GtkButton *button, gpointer data)
{
    (void)button;
    App *app = data;
    const char *id = selected_profile(app, app->edit_profile);
    if (!app->profile_dirty || id == NULL || app->operation != NULL || !administrator_ready(app)) return;
    g_autoptr(GString) before = g_string_new(NULL);
    g_autoptr(GString) after = g_string_new(NULL);
    if (!preference_values(app, before, after)) return;
    const char *args[] = {"profile", "save", id, before->str, after->str};
    g_autofree gchar *title = g_strdup_printf("Save changes to %s", id);
    start_action(app, title, NULL, TRUE, TRUE, G_N_ELEMENTS(args), args);
}

static void profile_saved(App *app)
{
    for (guint i = 0; i < G_N_ELEMENTS(profile_settings); i++) {
        const char *key = profile_settings[i][0];
        GtkDropDown *choice = g_hash_table_lookup(app->setting_choices, key);
        g_object_set_data_full(G_OBJECT(choice), "saved-value", g_strdup(preference_value(choice, key)), g_free);
    }
    app->profile_dirty = FALSE;
}

static void show_editor(App *app, gboolean editing)
{
    gtk_widget_set_visible(app->profile_editor, editing);
    gtk_widget_set_visible(app->profile_list, !editing);
    if (!editing) {
        reset_profile_choices(app);
        gtk_label_set_text(app->profile_details, "");
        app->editor_revision++;
    }
}

static void leave_editor(App *app, const char *page)
{
    if (g_strcmp0(page, "profile-firewall") == 0) {
        if (!selected_profile(app, app->edit_profile)) return;
        gtk_drop_down_set_selected(app->access_profile, gtk_drop_down_get_selected(app->edit_profile));
        page = "office";
    }
    show_editor(app, FALSE);
    if (g_strcmp0(page, "close") == 0) gtk_window_close(app->window);
    else if (page != NULL) select_page(app, page);
}

static void leave_response(AdwMessageDialog *dialog, const char *response, gpointer data)
{
    App *app = data;
    if (app->preview != dialog) return;
    app->preview = NULL;
    const char *page = g_object_get_data(G_OBJECT(dialog), "destination");
    update_actions(app);
    if (g_str_equal(response, "discard")) leave_editor(app, page);
    else if (g_str_equal(response, "save")) {
        save_preferences(NULL, app);
        if (app->operation != NULL && app->operation->profile_save)
            app->operation->leave_after_save = page;
    }
}

static gboolean confirm_leave(App *app, const char *page)
{
    if (!app->profile_dirty || !gtk_widget_get_visible(app->profile_editor)) return FALSE;
    if (app->preview != NULL || app->operation != NULL) return TRUE;
    app->preview = ADW_MESSAGE_DIALOG(adw_message_dialog_new(app->window, "Save your edits?",
        "Discard removes your unsaved choices. Cancel keeps the editor open."));
    g_object_set_data(G_OBJECT(app->preview), "destination", (gpointer)page);
    adw_message_dialog_add_responses(app->preview, "cancel", "Cancel", "discard", "Discard", "save", "Save", NULL);
    adw_message_dialog_set_response_appearance(app->preview, "discard", ADW_RESPONSE_DESTRUCTIVE);
    adw_message_dialog_set_default_response(app->preview, "cancel");
    adw_message_dialog_set_close_response(app->preview, "cancel");
    g_signal_connect(app->preview, "response", G_CALLBACK(leave_response), app);
    update_actions(app);
    gtk_window_present(GTK_WINDOW(app->preview));
    return TRUE;
}

static void profile_actions(App *app)
{
    if (app->profile_create == NULL || app->profile_ids == NULL) return;
    const char *id = selected_profile(app, app->edit_profile);
    const char *name = gtk_editable_get_text(app->profile_name);
    const char *issue = NULL;
    if (id == NULL) issue = "The profile is no longer available. Choose a profile to continue.";
    else if (app->profile_ids->len >= 64) issue = "All 64 profiles are in use. Delete an unused custom profile before creating another.";
    else if (*name && g_ptr_array_find_with_equal_func(app->profile_ids, name, g_str_equal, NULL))
        issue = "That profile name is already in use.";
    else if (*name && !octoshield_custom_profile_id(name))
        issue = "Use an unreserved name of 1–32 lowercase letters, digits or hyphens, starting with a letter.";
    gtk_label_set_text(app->profile_issue, issue != NULL ? issue : "");
    gtk_widget_set_visible(GTK_WIDGET(app->profile_issue), issue != NULL);
    gboolean enabled = gtk_widget_get_sensitive(GTK_WIDGET(app->edit_profile));
    gtk_widget_set_sensitive(app->profile_create, enabled && *name && issue == NULL);
    preference_changed(app);
}

static void open_profile_editor(App *app, const char *id)
{
    guint index;
    gtk_editable_set_text(app->profile_name, "");
    if (!g_ptr_array_find_with_equal_func(app->profile_ids, id, g_str_equal, &index)) {
        gtk_drop_down_set_selected(app->edit_profile, GTK_INVALID_LIST_POSITION);
        gtk_label_set_text(app->profile_details, "The copy is missing from the current profile list. Refresh and choose a profile.");
        return;
    }
    gtk_drop_down_set_selected(app->edit_profile, index);
    gtk_expander_set_expanded(app->create_group, FALSE);
    gtk_check_button_set_active(app->transfer, FALSE);
    GtkListBoxRow *card = gtk_list_box_get_row_at_index(app->profile_cards, (int)index);
    gtk_label_set_text(app->editor_title, card && g_strcmp0(id, g_object_get_data(G_OBJECT(card), "profile")) == 0 ?
        adw_preferences_row_get_title(ADW_PREFERENCES_ROW(card)) : id);
    show_editor(app, TRUE);
    const char *args[] = {"profile", "show", id};
    start_action_full(app, "Inspect profile configuration", NULL, TRUE, FALSE, G_N_ELEMENTS(args), args, TRUE);
}

static GtkWidget *profile_selector(App *app)
{
    GtkStringList *model = gtk_string_list_new(NULL);
    for (guint i = 0; i < app->profile_ids->len; i++)
        gtk_string_list_append(model, g_ptr_array_index(app->profile_ids, i));
    GtkWidget *selector = gtk_drop_down_new(G_LIST_MODEL(model), NULL);
    gtk_widget_set_size_request(selector, 120, -1);
    g_ptr_array_add(app->profile_selectors, selector);
    g_ptr_array_add(app->operation_widgets, selector);
    return selector;
}

static void profile_clicked(GtkButton *button, gpointer data)
{
    (void)button;
    ProfileBinding *binding = data;
    App *app = binding->app;
    const char *profile = binding->profile != NULL ? selected_profile(app, binding->profile) : NULL;
    const char *args[5] = {"profile", NULL};
    const char *title = "Apply profile";
    const char *impact = "The helper will show the exact changes and ask before applying them. Profile changes can disconnect devices and network services.";
    gsize count = 0;
    if (binding->profile != NULL && profile == NULL) {
        toast(app, "Choose a profile to continue.");
        return;
    }
    switch (binding->command) {
    case PROFILE_APPLY:
        args[1] = "apply"; args[2] = profile; count = 3;
        if (binding->control != NULL) { args[3] = binding->control; count = 4; }
        break;
    case PROFILE_RESTORE:
        args[1] = "restore"; count = 2; title = "Restore previous system settings";
        if (binding->control != NULL) { args[2] = binding->control; count = 3; }
        break;
    case PROFILE_CREATE:
        args[1] = "create"; args[2] = gtk_editable_get_text(app->profile_name); args[3] = profile; count = 4;
        if (!gtk_check_button_get_active(app->transfer)) args[count++] = "preferences";
        title = "Create a profile"; impact = NULL;
        break;
    case PROFILE_DELETE:
        args[1] = "delete"; args[2] = profile; count = 3; title = "Delete this profile";
        break;
    case PROFILE_ENROLL:
        args[0] = "usb"; args[1] = "enroll"; args[2] = profile; count = 3;
        title = "Prepare trusted USB devices for this profile";
        impact = "Disconnect untrusted devices. Review every connected device before remembering the set for this profile.";
        break;
    }
    start_action(app, title, impact, TRUE, TRUE, count, args);
}

static GtkWidget *profile_button(App *app, const char *label, ProfileCommand command,
                                 GtkDropDown *profile, const char *control)
{
    GtkWidget *button = gtk_button_new_with_label(label);
    gtk_widget_set_valign(button, GTK_ALIGN_CENTER);
    ProfileBinding *binding = g_new0(ProfileBinding, 1);
    binding->app = app; binding->command = command; binding->profile = profile;
    binding->control = control;
    g_object_set_data_full(G_OBJECT(button), "profile-binding", binding, g_free);
    g_signal_connect(button, "clicked", G_CALLBACK(profile_clicked), binding);
    g_ptr_array_add(app->operation_widgets, button);
    return button;
}

static GtkWidget *status_row(App *app, const char *section, const char *key, const char *title)
{
    StatusRow *binding = g_new0(StatusRow, 1);
    binding->section = section; binding->key = key;
    binding->row = ADW_ACTION_ROW(adw_action_row_new());
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(binding->row), title);
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(binding->row), FALSE);
    adw_action_row_set_subtitle(binding->row, "Waiting for a current system observation");
    adw_action_row_set_subtitle_lines(binding->row, 3);
    binding->badge = GTK_LABEL(gtk_label_new("Unable to verify"));
    gtk_label_set_wrap(binding->badge, TRUE);
    gtk_label_set_max_width_chars(binding->badge, 16);
    gtk_label_set_justify(binding->badge, GTK_JUSTIFY_CENTER);
    gtk_widget_add_css_class(GTK_WIDGET(binding->badge), "shield-status");
    gtk_widget_set_valign(GTK_WIDGET(binding->badge), GTK_ALIGN_CENTER);
    binding->icon = GTK_IMAGE(gtk_image_new_from_icon_name("dialog-question-symbolic"));
    adw_action_row_add_prefix(binding->row, GTK_WIDGET(binding->icon));
    adw_action_row_add_suffix(binding->row, GTK_WIDGET(binding->badge));
    const char *action = NULL;
    if (g_str_equal(key, "firewall")) action = "Review rules";
    else if (g_str_equal(key, "network")) action = "Review change";
    else if (g_str_equal(key, "usb") && app->overview_rows == 0) action = "Review device";
    else if (g_str_equal(key, "services")) action = "View services";
    else if (g_str_equal(key, "monitor")) action = "View monitoring";
    else if (g_str_equal(key, "disk_encryption") || g_str_equal(key, "containers") || g_str_equal(key, "forwarding") ||
             g_str_equal(key, "secure_boot") || g_str_equal(key, "thunderbolt"))
        action = "Review";
    if (action != NULL) {
        GtkWidget *review = gtk_button_new_with_label(action);
        binding->review = GTK_BUTTON(review);
        gtk_widget_set_valign(review, GTK_ALIGN_CENTER);
        g_object_set_data(G_OBJECT(review), "topic", (gpointer)key);
        g_signal_connect(review, "clicked", G_CALLBACK(review_status_clicked), app);
        g_ptr_array_add(app->operation_widgets, review);
        adw_action_row_add_suffix(binding->row, review);
        adw_action_row_set_activatable_widget(binding->row, review);
    }
    g_ptr_array_add(app->status_rows, binding);
    return GTK_WIDGET(binding->row);
}

static gboolean unfinished_change(const char *result, const char *step)
{
    return g_str_equal(result, "failed") || g_str_equal(result, "pending") || g_str_equal(result, "applying") ||
        (step && !g_str_equal(step, "verified"));
}

static void update_status_row(StatusRow *row, JsonObject *root)
{
    JsonObject *data = object_member(object_member(root, row->section), row->key);
    gboolean repairs = g_str_equal(row->section, "recovery") && g_str_equal(row->key, "repairs");
    const char *state = string_member(data, "state", "unknown");
    if (repairs) {
        const char *summary = string_member(data, "summary", NULL);
        if (summary == NULL || g_utf8_strlen(summary, -1) > 1024 ||
            (!g_str_equal(state, "active") && !g_str_equal(state, "inactive") &&
             !g_str_equal(state, "partial") && !g_str_equal(state, "unknown") && !g_str_equal(state, "unsupported"))) {
            data = NULL;
            state = "unknown";
        }
    }
    JsonObject *profile_state = object_member(root, "profiles");
    JsonNode *available = profile_state != NULL ? json_object_get_member(profile_state, "available") : NULL;
    const char *result = string_member(object_member(object_member(profile_state, "results"), row->key), "status", "");
    const char *step = string_member(object_member(profile_state, "switch"), row->key, NULL);
    gboolean incomplete = g_str_equal(row->section, "controls") && unfinished_change(result, step);
    if (incomplete) state = "partial";
    if (row->review != NULL && g_str_equal(row->key, "firewall"))
        gtk_button_set_label(row->review, incomplete ? "Review change" : "Review rules");
    gboolean managed = g_str_equal(row->section, "controls") && (g_str_equal(row->key, "firewall") || g_str_equal(row->key, "usb") || g_str_equal(row->key, "network") || g_str_equal(row->key, "services") || g_str_equal(row->key, "monitor"));
    if (managed && available != NULL && JSON_NODE_HOLDS_VALUE(available) && json_node_get_value_type(available) == G_TYPE_BOOLEAN && !json_node_get_boolean(available))
        state = "unknown";
    gboolean disabled = boolean_member(data, "disabled_by_profile") &&
        ((g_str_equal(row->key, "monitor") && g_str_equal(state, "inactive")) ||
         (g_str_equal(row->key, "services") && g_str_equal(state, "active")));
    JsonObject *inventory = object_member(root, "usb");
    JsonObject *source = inventory != NULL ? inventory : data;
    JsonNode *pending = source != NULL ? json_object_get_member(source, "pending") : NULL;
    gboolean awaiting = g_str_equal(row->key, "usb") && pending != NULL && JSON_NODE_HOLDS_VALUE(pending) &&
        json_node_get_value_type(pending) == G_TYPE_INT64 && json_node_get_int(pending) > 0 && g_str_equal(state, "active");
    row->issue = !disabled && (!g_str_equal(state, "active") || awaiting);
    const char *label = "Unable to verify";
    const char *icon = "dialog-question-symbolic";
    const char *css = "dim-label";
    if (disabled) { label = "Disabled by profile"; icon = "emblem-ok-symbolic"; css = "success"; }
    else if (awaiting) { label = "Awaiting approval"; icon = "changes-prevent-symbolic"; css = "warning"; }
    else if (g_str_equal(state, "active")) { label = managed ? "Protected" : "Active"; icon = "object-select-symbolic"; css = "success"; }
    else if (g_str_equal(state, "inactive")) { label = managed ? "Setup required" : "Inactive"; icon = "media-playback-stop-symbolic"; css = "warning"; }
    else if (g_str_equal(state, "partial")) { label = "Needs attention"; icon = "dialog-warning-symbolic"; css = "warning"; }
    else if (g_str_equal(state, "unsupported")) { label = "Not available"; icon = "dialog-information-symbolic"; }
    if (g_str_equal(row->key, "usb") && g_str_equal(state, "unknown")) {
        const char *action = string_member(data, "action", "");
        if (g_str_equal(action, "setup")) label = "Setup required";
        if (g_str_equal(action, "resume")) label = "Setup incomplete";
        if (g_str_equal(action, "start")) label = "Stopped";
    }
    if (g_str_equal(state, "active") && g_str_equal(row->key, "disk_encryption")) label = "Encryption detected";
    if (g_str_equal(state, "active") && g_str_equal(row->key, "containers")) label = "Bindings inspected";
    if (g_str_equal(row->key, "forwarding") && boolean_member(data, "context_only")) {
        label = "Network context";
        icon = "dialog-information-symbolic";
        row->issue = FALSE;
    }
    if (repairs) {
        if (g_str_equal(state, "active")) label = "Up to date";
        else if (g_str_equal(state, "partial")) label = "Repair available";
        else if (g_str_equal(state, "unknown")) label = "Needs review";
    }
    gtk_label_set_text(row->badge, label);
    gtk_image_set_from_icon_name(row->icon, icon);
    static const char *const classes[] = {"dim-label", "success", "warning"};
    for (gsize i = 0; i < G_N_ELEMENTS(classes); i++) {
        gtk_widget_remove_css_class(GTK_WIDGET(row->badge), classes[i]);
        gtk_widget_remove_css_class(GTK_WIDGET(row->icon), classes[i]);
    }
    gtk_widget_add_css_class(GTK_WIDGET(row->badge), css);
    gtk_widget_add_css_class(GTK_WIDGET(row->icon), css);
    const char *summary = string_member(data, "summary", repairs ?
        "Refresh to check for retired settings." :
        "No recent verified observation. Check the status service or run an inspection.");
    g_autofree gchar *safe = octoshield_text_sanitize(summary, -1);
    JsonObject *profiles = object_member(root, "profiles");
    const char *assignment = g_str_equal(row->section, "controls") ? string_member(object_member(profiles, "assignments"), row->key, NULL) : NULL;
    const char *override = g_str_equal(row->section, "controls") ? string_member(object_member(profiles, "overrides"), row->key, NULL) : NULL;
    g_autofree gchar *subtitle = assignment != NULL ? g_strdup_printf("%s%s · %s", assignment, override != NULL ? " (override)" : "", safe) : g_strdup(safe);
    adw_action_row_set_subtitle(row->row, subtitle);
}

static void update_catalog(App *app, JsonArray *catalog)
{
    if (catalog == NULL || json_array_get_length(catalog) == 0 || json_array_get_length(catalog) > 128)
        return;
    g_autoptr(GPtrArray) ids = g_ptr_array_new_with_free_func(g_free);
    g_autoptr(GPtrArray) names = g_ptr_array_new_with_free_func(g_free);
    for (guint i = 0; i < json_array_get_length(catalog); i++) {
        JsonNode *node = json_array_get_element(catalog, i);
        if (!JSON_NODE_HOLDS_OBJECT(node)) return;
        JsonObject *item = json_node_get_object(node);
        const char *id = string_member(item, "id", "");
        if (!g_regex_match_simple("^[a-z][a-z0-9-]{0,31}$", id, 0, 0) ||
            g_ptr_array_find_with_equal_func(ids, id, g_str_equal, NULL)) return;
        g_ptr_array_add(ids, g_strdup(id));
        g_ptr_array_add(names, octoshield_text_sanitize(string_member(item, "name", id), -1));
    }
    gboolean changed = ids->len != app->profile_ids->len;
    for (guint i = 0; !changed && i < ids->len; i++)
        changed = !g_str_equal(g_ptr_array_index(ids, i), g_ptr_array_index(app->profile_ids, i));
    if (!changed) return;
    app->access_syncing = TRUE;
    for (guint i = 0; i < app->profile_selectors->len; i++) {
        GtkDropDown *selector = g_ptr_array_index(app->profile_selectors, i);
        const char *selected = selected_profile(app, selector);
        guint selected_index = GTK_INVALID_LIST_POSITION;
        GtkStringList *model = gtk_string_list_new(NULL);
        for (guint j = 0; j < ids->len; j++) {
            gtk_string_list_append(model, g_ptr_array_index(names, j));
            if (g_strcmp0(selected, g_ptr_array_index(ids, j)) == 0) selected_index = j;
        }
        if (selector == app->access_profile && selected_index == GTK_INVALID_LIST_POSITION &&
            (selected != NULL || app->access_profile_initialized)) {
            gtk_string_list_append(model, "Selected profile is no longer available");
            selected_index = ids->len;
            app->access_profile_invalid = TRUE;
            access_invalidate(app, "The selected profile is no longer available. Choose a profile and inspect it; your permission draft is retained.");
        }
        if (selected_index == GTK_INVALID_LIST_POSITION) {
            gtk_string_list_append(model, "Choose a profile…");
            selected_index = ids->len;
        }
        gtk_drop_down_set_model(selector, G_LIST_MODEL(model));
        gtk_drop_down_set_selected(selector, selected_index);
        g_object_unref(model);
    }
    g_ptr_array_unref(app->profile_ids);
    app->profile_ids = g_steal_pointer(&ids);
    app->access_syncing = FALSE;
    if (selected_profile(app, app->edit_profile) == NULL) {
        app->editor_revision++;
        reset_profile_choices(app);
        gtk_widget_set_visible(app->profile_fields, FALSE);
        gtk_label_set_text(app->profile_details, "");
        gtk_label_set_text(app->editor_title, "Profile unavailable");
        gtk_label_set_text(app->editor_scope, "The selected profile is no longer available. Choose a profile to continue.");
    }
    profile_actions(app);
}

struct UsbDevice {
    App *app;
    gchar *id;
    gchar *token;
    gchar *profile;
    gchar *name;
    gchar *state;
    gchar *identity;
    gchar *details;
    gboolean remembered;
};

static void usb_device_free(gpointer data)
{
    UsbDevice *device = data;
    g_free(device->id); g_free(device->token); g_free(device->profile);
    g_free(device->name); g_free(device->state); g_free(device->identity); g_free(device->details);
    g_free(device);
}

static UsbDevice *usb_device_copy(const UsbDevice *device)
{
    UsbDevice *copy = g_new0(UsbDevice, 1);
    *copy = *device;
    copy->id = g_strdup(device->id); copy->token = g_strdup(device->token);
    copy->profile = g_strdup(device->profile); copy->name = g_strdup(device->name);
    copy->state = g_strdup(device->state); copy->identity = g_strdup(device->identity);
    copy->details = g_strdup(device->details);
    return copy;
}

static gchar *usb_decision_key(const UsbDevice *device)
{
    return g_strdup_printf("%s:%s", device->profile, device->token);
}

static gboolean usb_device_current(App *app, const UsbDevice *device)
{
    if (!app->usb_cache_valid || !app->local_session_ready || !octoshield_token_valid(device->token) || !device->profile[0] ||
        g_strcmp0(device->profile, app->usb_profile) != 0) return FALSE;
    for (guint i = 0; i < app->usb_inventory_rows->len; i++) {
        UsbDevice *current = g_ptr_array_index(app->usb_inventory_rows, i);
        if (g_str_equal(device->token, current->token) && g_str_equal(device->id, current->id) &&
            g_str_equal(device->state, current->state) && device->remembered == current->remembered &&
            g_str_equal(device->profile, current->profile)) return TRUE;
    }
    return FALSE;
}

/* The user agent handles deduplication across launches. Its private batch
 * can only request a prompt for an attachment in the live inventory. */
static void usb_requested_keys(App *app, const char *path)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return;
    struct stat st;
    char data[32768];
    gboolean valid = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == getuid() &&
        (st.st_mode & 07777) == 0600 && st.st_nlink == 1 && st.st_size > 0 && st.st_size <= (off_t)sizeof(data) &&
        read(fd, data, (gsize)st.st_size) == st.st_size;
    close(fd);
    g_autoptr(JsonParser) parser = json_parser_new();
    if (!valid || !json_parser_load_from_data(parser, data, st.st_size, NULL)) return;
    JsonNode *root = json_parser_get_root(parser);
    if (root == NULL || !JSON_NODE_HOLDS_ARRAY(root)) return;
    JsonArray *keys = json_node_get_array(root);
    if (json_array_get_length(keys) > 256) return;
    for (guint i = 0; i < json_array_get_length(keys); i++) {
        JsonNode *node = json_array_get_element(keys, i);
        if (!JSON_NODE_HOLDS_VALUE(node) || json_node_get_value_type(node) != G_TYPE_STRING) continue;
        const char *key = json_node_get_string(node);
        if (g_regex_match_simple("^[a-z][a-z0-9-]{0,31}:[a-f0-9]{64}$", key, 0, 0))
            g_hash_table_add(app->usb_requested, g_strdup(key));
    }
}

static gboolean usb_prompt_next(gpointer data)
{
    maybe_prompt_usb(data);
    return G_SOURCE_REMOVE;
}

static void usb_prompt_response(AdwMessageDialog *dialog, const char *response, gpointer data)
{
    UsbDevice *device = data;
    App *app = device->app;
    if (app->usb_prompt != dialog) return;
    app->usb_prompt = NULL;
    gboolean allow = g_str_equal(response, "once") || g_str_equal(response, "profile");
    if (allow && adw_message_dialog_get_response_enabled(dialog, response) && usb_device_current(app, device)) {
        const char *args[] = {"usb", "approve", device->id, device->token, device->profile, response};
        start_action(app, "Authorize USB device", NULL, TRUE, TRUE, G_N_ELEMENTS(args), args);
    } else if (allow) {
        toast(app, "The device, USB profile or session changed. Refresh and review it again.");
    }
    update_actions(app);
    if (!app->shutting_down) g_idle_add(usb_prompt_next, app);
}

static void show_usb_prompt(UsbDevice *device)
{
    App *app = device->app;
    if (app->shutting_down || app->usb_prompt != NULL || app->operation != NULL || app->preview != NULL ||
        app->smoke_test || !usb_device_current(app, device)) return;
    g_autofree gchar *key = usb_decision_key(device);
    g_hash_table_remove(app->usb_requested, key);
    gboolean already_allowed = g_str_equal(device->state, "allowed");
    GtkWidget *dialog = adw_message_dialog_new(app->window, already_allowed ? "Remember this USB device?" : "Allow this USB device?", NULL);
    g_autofree gchar *body = g_strdup_printf("%s\n%s\n\nUSB profile: %s\n\n%s Device names are supplied by the hardware and do not prove its identity.", device->name, device->identity, device->profile,
        already_allowed ? "This device is currently allowed. Remember it only if you trust it in this profile." : "Keep it blocked unless you expected this device.");
    adw_message_dialog_set_body(ADW_MESSAGE_DIALOG(dialog), body);
    GtkWidget *content = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_box_append(GTK_BOX(content), text_label(device->remembered ?
        "Allow now resumes access. Forget removes the saved permission." : already_allowed ?
        "Remember only if you trust this device on this port." :
        "One-time access ends on unplug, a profile change or a USBGuard restart. Saved approvals apply only on this port and in this profile.", "dim-label"));
    GtkWidget *details = gtk_expander_new("Details");
    gtk_expander_set_child(GTK_EXPANDER(details), text_label(device->details, NULL));
    gtk_box_append(GTK_BOX(content), details);
    adw_message_dialog_set_extra_child(ADW_MESSAGE_DIALOG(dialog), content);
    g_autofree gchar *remember = g_strdup_printf("Remember in %c%s", g_ascii_toupper(device->profile[0]), device->profile + 1);
    adw_message_dialog_add_response(ADW_MESSAGE_DIALOG(dialog), "block", already_allowed ? "Cancel" : "Keep blocked");
    if (!already_allowed) {
        adw_message_dialog_add_response(ADW_MESSAGE_DIALOG(dialog), "once", device->remembered ? "Allow now" : "Allow once");
        adw_message_dialog_set_response_appearance(ADW_MESSAGE_DIALOG(dialog), "block", ADW_RESPONSE_SUGGESTED);
    }
    adw_message_dialog_add_response(ADW_MESSAGE_DIALOG(dialog), "profile", remember);
    adw_message_dialog_set_response_enabled(ADW_MESSAGE_DIALOG(dialog), "profile", !device->remembered);
    adw_message_dialog_set_default_response(ADW_MESSAGE_DIALOG(dialog), "block");
    adw_message_dialog_set_close_response(ADW_MESSAGE_DIALOG(dialog), "block");
    app->usb_prompt = ADW_MESSAGE_DIALOG(dialog);
    UsbDevice *copy = usb_device_copy(device);
    g_object_set_data_full(G_OBJECT(dialog), "usb-device", copy, usb_device_free);
    g_signal_connect(dialog, "response", G_CALLBACK(usb_prompt_response), copy);
    update_actions(app);
    gtk_window_present(GTK_WINDOW(dialog));
}

static void maybe_prompt_usb(App *app)
{
    if ((!administrator_ready(app) && !app->usb_review_launch) || !app->usb_automatic || app->shutting_down || app->usb_inventory_rows == NULL || app->usb_prompt != NULL || !app->local_session_ready ||
        !app->usb_cache_valid || app->operation != NULL || app->preview != NULL || app->pending_request != NULL ||
        (app->session != NULL && !app->session->ready) || app->smoke_test) return;
    for (guint i = 0; i < app->usb_inventory_rows->len; i++) {
        UsbDevice *device = g_ptr_array_index(app->usb_inventory_rows, i);
        if ((!g_str_equal(device->state, "blocked") && !g_str_equal(device->state, "rejected")) || !octoshield_token_valid(device->token)) continue;
        g_autofree gchar *key = usb_decision_key(device);
        if (g_hash_table_contains(app->usb_requested, key)) { show_usb_prompt(device); return; }
    }
    if (app->usb_review_launch && !administrator_ready(app) && app->pending_request == NULL && app->session == NULL) gtk_window_close(app->window);
}

static void usb_review_clicked(GtkButton *button, gpointer data)
{
    (void)button;
    show_usb_prompt(data);
}

static void usb_revoke_clicked(GtkButton *button, gpointer data)
{
    UsbDevice *device = data;
    App *app = device->app;
    if (!usb_device_current(app, device)) { toast(app, "Refresh the device list before changing this device"); return; }
    const char *mode = g_object_get_data(G_OBJECT(button), "usb-mode");
    g_autofree gchar *key = usb_decision_key(device);
    g_hash_table_remove(app->usb_requested, key);
    const char *args[] = {"usb", "revoke", device->id, device->token, device->profile, mode};
    start_action(app, g_str_equal(mode, "forget") ? "Forget USB approval" : "Block USB device", NULL, TRUE, TRUE, G_N_ELEMENTS(args), args);
}

static GtkWidget *usb_row_button(UsbDevice *device, const char *label, const char *mode)
{
    GtkWidget *button = gtk_button_new_with_label(label);
    gtk_widget_set_valign(button, GTK_ALIGN_CENTER);
    if (mode != NULL) g_object_set_data(G_OBJECT(button), "usb-mode", (gpointer)mode);
    g_signal_connect(button, "clicked", mode != NULL ? G_CALLBACK(usb_revoke_clicked) : G_CALLBACK(usb_review_clicked), device);
    return button;
}

static GtkWidget *usb_device_row(const char *name, const char *subtitle, const char *details)
{
    GtkWidget *row = adw_expander_row_new();
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row), FALSE);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), name);
    adw_expander_row_set_subtitle(ADW_EXPANDER_ROW(row), subtitle);
    GtkWidget *detail = adw_action_row_new();
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(detail), FALSE);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(detail), "Details");
    adw_action_row_set_subtitle(ADW_ACTION_ROW(detail), details);
    adw_expander_row_add_row(ADW_EXPANDER_ROW(row), detail);
    return row;
}

static void usb_forget_saved(GtkButton *button, gpointer data)
{
    App *app = data;
    const char *profile = g_object_get_data(G_OBJECT(button), "profile");
    if (!administrator_ready(app) || !app->usb_cache_valid || g_strcmp0(profile, app->usb_profile) != 0) return;
    const char *args[] = {"usb", "forget-saved", g_object_get_data(G_OBJECT(button), "token"), profile};
    start_action(app, "Forget USB approval", NULL, TRUE, TRUE, G_N_ELEMENTS(args), args);
}

static gboolean show_usb_saved(App *app, JsonObject *root)
{
    JsonArray *saved = array_member(root, "saved");
    const char *profile = string_member(root, "profile", "");
    if (saved == NULL || json_array_get_length(saved) > 512 || g_strcmp0(profile, app->usb_profile) != 0) return FALSE;
    guint count = json_array_get_length(saved);
    for (guint i = 0; i < count; i++) {
        JsonNode *node = json_array_get_element(saved, i);
        if (!JSON_NODE_HOLDS_OBJECT(node)) return FALSE;
        JsonObject *item = json_node_get_object(node);
        JsonNode *connected = json_object_get_member(item, "connected");
        if (!octoshield_token_valid(string_member(item, "token", NULL)) || connected == NULL ||
            !JSON_NODE_HOLDS_VALUE(connected) || json_node_get_value_type(connected) != G_TYPE_BOOLEAN) return FALSE;
    }
    clear_list(app->usb_saved);
    g_autofree gchar *summary = g_strdup_printf("%u saved approval%s in %s. Forget removes the saved permission for this device and port.",
        count, count == 1 ? "" : "s", profile);
    gtk_label_set_text(app->usb_saved_summary, summary);
    for (guint i = 0; i < count; i++) {
        JsonObject *item = json_array_get_object_element(saved, i);
        const char *label = string_member(item, "label", "");
        const char *functions = string_member(item, "functions", "");
        gboolean connected = boolean_member(item, "connected");
        g_autofree gchar *title = octoshield_text_sanitize(*label ? label : "Remembered USB device", -1);
        g_autofree gchar *identity = g_strdup_printf("%s · port %s · %s", *functions ? functions : "Functions unknown",
            string_member(item, "port", "unknown"), connected ? "Connected" : "Unplugged");
        g_autofree gchar *subtitle = octoshield_text_sanitize(identity, -1);
        g_autofree gchar *details = octoshield_text_sanitize(string_member(item, "vendor_product", "Identity unavailable"), -1);
        GtkWidget *row = usb_device_row(title, subtitle, details);
        if (!connected) {
            GtkWidget *button = gtk_button_new_with_label("Forget…");
            gtk_widget_set_valign(button, GTK_ALIGN_CENTER);
            g_object_set_data_full(G_OBJECT(button), "profile", g_strdup(profile), g_free);
            g_object_set_data_full(G_OBJECT(button), "token", g_strdup(string_member(item, "token", "")), g_free);
            g_signal_connect(button, "clicked", G_CALLBACK(usb_forget_saved), app);
            adw_expander_row_add_suffix(ADW_EXPANDER_ROW(row), button);
        }
        gtk_list_box_append(app->usb_saved, row);
    }
    return TRUE;
}

static void show_usb_devices(App *app, JsonArray *devices)
{
    if (app->usb_devices == NULL) return;
    g_autofree gchar *signature = NULL;
    if (devices != NULL && json_array_get_length(devices) <= 512) {
        g_autoptr(JsonNode) node = json_node_new(JSON_NODE_ARRAY);
        json_node_set_array(node, devices);
        g_autoptr(JsonGenerator) generator = json_generator_new();
        json_generator_set_root(generator, node);
        g_autofree gchar *json = json_generator_to_data(generator, NULL);
        g_autofree gchar *data = g_strconcat(app->usb_profile != NULL ? app->usb_profile : "", json, NULL);
        signature = g_compute_checksum_for_string(G_CHECKSUM_SHA256, data, -1);
    }
    if (signature != NULL && g_strcmp0(signature, app->usb_inventory_signature) == 0) {
        maybe_prompt_usb(app);
        return;
    }
    g_free(app->usb_inventory_signature);
    app->usb_inventory_signature = g_steal_pointer(&signature);
    clear_list(app->usb_saved);
    gtk_label_set_text(app->usb_saved_summary, app->usb_cache_valid ?
        "Refresh to check saved permissions for the current USB profile." : "USB inventory is unavailable.");
    request_usb_saved(app);
    /* Never leave actionable rows behind when the observation disappears. */
    clear_list(app->usb_devices);
    g_ptr_array_set_size(app->usb_inventory_rows, 0);
    if (devices == NULL || json_array_get_length(devices) > 512) {
        if (app->usb_prompt != NULL) gtk_window_close(GTK_WINDOW(app->usb_prompt));
        return;
    }
    guint pending = 0;
    g_autoptr(GHashTable) attached = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    for (guint i = 0; i < json_array_get_length(devices); i++) {
        JsonNode *node = json_array_get_element(devices, i);
        if (node == NULL || !JSON_NODE_HOLDS_OBJECT(node)) continue;
        JsonObject *object = json_node_get_object(node);
        JsonNode *id_node = json_object_get_member(object, "id");
        if (id_node == NULL || !JSON_NODE_HOLDS_VALUE(id_node) || json_node_get_value_type(id_node) != G_TYPE_INT64) continue;
        gint64 id = json_node_get_int(id_node);
        if (id < 1 || id > G_GINT64_CONSTANT(4294967294)) continue;
        UsbDevice *device = g_new0(UsbDevice, 1);
        device->app = app;
        device->id = g_strdup_printf("%" G_GINT64_FORMAT, id);
        device->token = g_strdup(string_member(object, "token", ""));
        device->profile = g_strdup(string_member(object, "profile", app->usb_profile != NULL ? app->usb_profile : "unmanaged"));
        device->state = g_strdup(string_member(object, "state", "unknown"));
        const char *name = string_member(object, "name", "");
        if (*name == '\0') name = string_member(object, "label", "USB device");
        if (*name == '\0') name = "USB device";
        device->name = octoshield_text_sanitize(name, -1);
        const char *functions = string_member(object, "functions", "");
        g_autofree gchar *identity = g_strdup_printf("%s · port %s",
            *functions ? functions : string_member(object, "category", "USB device"), string_member(object, "port", "unknown"));
        device->identity = octoshield_text_sanitize(identity, -1);
        g_autofree gchar *details = g_strdup_printf("ID %s · %s", device->id, string_member(object, "vendor_product", "identity unavailable"));
        device->details = octoshield_text_sanitize(details, -1);
        device->remembered = boolean_member(object, "remembered");
        gboolean blocked = g_str_equal(device->state, "blocked") || g_str_equal(device->state, "rejected");
        gboolean allowed = g_str_equal(device->state, "allowed");
        gint position = blocked ? (gint)pending++ : -1;
        g_ptr_array_insert(app->usb_inventory_rows, position, device);
        if (blocked && octoshield_token_valid(device->token)) g_hash_table_add(attached, usb_decision_key(device));
        const char *state = blocked ? "Blocked" : allowed ? "Allowed" : "Authorization unknown";
        const char *scope = device->remembered ? "Remembered" : allowed ? "Current connection" : "Not remembered";
        g_autofree gchar *subtitle = g_strdup_printf("%s · %s · %s\n%s", state, scope, device->profile, device->identity);
        GtkWidget *row = usb_device_row(device->name, subtitle, device->details);
        GtkWidget *icon = gtk_image_new_from_icon_name(blocked ? "changes-prevent-symbolic" : allowed ? "emblem-ok-symbolic" : "dialog-question-symbolic");
        gtk_widget_add_css_class(icon, blocked ? "warning" : allowed ? "success" : "dim-label");
        adw_expander_row_add_prefix(ADW_EXPANDER_ROW(row), icon);
        if (octoshield_token_valid(device->token)) {
            GtkWidget *buttons = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
            if (blocked) gtk_box_append(GTK_BOX(buttons), usb_row_button(device, "Review…", NULL));
            if (allowed) gtk_box_append(GTK_BOX(buttons), usb_row_button(device, "Block…", "block"));
            if (allowed && !device->remembered) gtk_box_append(GTK_BOX(buttons), usb_row_button(device, "Remember…", NULL));
            if (device->remembered) gtk_box_append(GTK_BOX(buttons), usb_row_button(device, "Forget…", "forget"));
            adw_expander_row_add_suffix(ADW_EXPANDER_ROW(row), buttons);
        }
        gtk_list_box_insert(app->usb_devices, row, position);
    }
    GHashTableIter iter; gpointer key;
    g_hash_table_iter_init(&iter, app->usb_requested);
    while (g_hash_table_iter_next(&iter, &key, NULL))
        if (!g_hash_table_contains(attached, key)) g_hash_table_iter_remove(&iter);
    if (app->usb_inventory_rows->len == 0) {
        GtkWidget *row = adw_action_row_new();
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), "No connected USB devices detected");
        adw_action_row_set_subtitle(ADW_ACTION_ROW(row), "Connected devices and their authorization will appear here automatically.");
        gtk_list_box_append(app->usb_devices, row);
    }
    if (app->usb_prompt != NULL) {
        UsbDevice *prompted = g_object_get_data(G_OBJECT(app->usb_prompt), "usb-device");
        if (!usb_device_current(app, prompted)) gtk_window_close(GTK_WINDOW(app->usb_prompt));
    }
    update_actions(app);
    maybe_prompt_usb(app);
}

static void request_usb_saved(App *app)
{
    if (!app->auth_required || !administrator_ready(app) || !app->usb_cache_valid || app->shutting_down ||
        g_strcmp0(gtk_stack_get_visible_child_name(app->pages), "usb") != 0) return;
    app->private_refresh |= USB_SAVED_INSPECTION;
    if (app->private_refresh_idle == 0) app->private_refresh_idle = g_idle_add(refresh_private, app);
}

static void render_usb_status(App *app, JsonObject *usb)
{
    JsonArray *devices = array_member(usb, "devices");
    app->usb_cache_valid = boolean_member(usb, "available") && devices != NULL && json_array_get_length(devices) <= 512;
    JsonNode *pending_node = usb != NULL ? json_object_get_member(usb, "pending") : NULL;
    gint64 pending = app->usb_cache_valid && pending_node != NULL && JSON_NODE_HOLDS_VALUE(pending_node) &&
        json_node_get_value_type(pending_node) == G_TYPE_INT64 ? json_node_get_int(pending_node) : -1;
    const char *profile = string_member(usb, "profile", "not assigned");
    g_autofree gchar *pending_text = pending < 0 ? g_strdup("Pending device count unavailable") :
        g_strdup_printf("USB profile: %s · %" G_GINT64_FORMAT " blocked device%s", profile, pending, pending == 1 ? "" : "s");
    gtk_label_set_text(app->usb_pending, pending_text);
    gtk_widget_set_visible(app->usb_records, app->usb_cache_valid);
    const char *action = string_member(usb, "action", "retry");
    app->usb_activation = g_str_equal(action, "setup") || g_str_equal(action, "resume") || g_str_equal(action, "start");
    gtk_button_set_label(app->usb_action, g_str_equal(action, "setup") ? "Set up" :
        g_str_equal(action, "resume") ? "Resume" : g_str_equal(action, "start") ? "Start" :
        g_str_equal(action, "review") ? "Review changes" : "Retry");
    gtk_widget_set_visible(GTK_WIDGET(app->usb_action), !g_str_equal(action, "none") || !app->usb_cache_valid);
    g_object_set_data_full(G_OBJECT(app->usb_action), "usb-review", g_str_equal(action, "review") ?
        octoshield_text_sanitize(string_member(usb, "summary", "The USB policy needs review."), -1) : NULL, g_free);
    g_free(app->usb_profile);
    app->usb_profile = g_strdup(profile);
    show_usb_devices(app, app->usb_cache_valid ? devices : NULL);
}

static void overview_issues(App *app)
{
    if (app->overview_issues == NULL) return;
    g_autoptr(GString) items = g_string_new(NULL);
    for (guint i = 0; i < MIN(app->overview_rows, G_N_ELEMENTS(main_checks)); i++) {
        StatusRow *row = g_ptr_array_index(app->status_rows, i);
        if (row->issue) g_string_append_printf(items, "%s%s", items->len ? ", " : "", main_checks[i].short_name);
    }
    g_autofree gchar *note = items->len ? g_strdup_printf("Review %s", items->str) : NULL;
    gtk_label_set_text(app->overview_issues, note != NULL ? note : "All five checks match their expected state");
    gtk_widget_set_visible(GTK_WIDGET(app->overview_issues), app->cache_valid);
}

static void monitoring_choice(GtkWidget *button, const char *state, const char *enable, const char *disable)
{
    Binding *binding = g_object_get_data(G_OBJECT(button), "binding");
    gboolean active = g_str_equal(state, "active");
    binding->action = find_action(active ? disable : enable);
    gtk_button_set_label(GTK_BUTTON(button), active ? "Disable…" : "Enable…");
    gtk_widget_set_visible(button, active || g_str_equal(state, "inactive"));
}

static void desktop_preference(App *app, const char *state)
{
    gboolean enabled = g_str_equal(state, "enabled") || g_str_equal(state, "enabled-runtime");
    gboolean disabled = g_str_equal(state, "disabled");
    adw_action_row_set_subtitle(app->notify_state, enabled ? "Enabled for this user" : disabled ?
                       "Disabled for this user" : "Desktop preference unavailable. Inspect the user service.");
    monitoring_choice(app->notify_toggle, enabled ? "active" : disabled ? "inactive" : "unknown",
                      "notify-enable", "notify-disable");
}

static void desktop_preference_ready(GObject *bus, GAsyncResult *result, gpointer data)
{
    App *app = data;
    g_autoptr(GVariant) reply = g_dbus_connection_call_finish(G_DBUS_CONNECTION(bus), result, NULL);
    app->notify_reading = FALSE;
    if (app->shutting_down || !administrator_ready(app)) return;
    const char *state = "";
    if (reply) g_variant_get(reply, "(&s)", &state);
    desktop_preference(app, state);
}

static void read_desktop_preference(App *app)
{
    if (app->notify_reading || !app->auth_required || !administrator_ready(app) || app->shutting_down) return;
    GDBusConnection *bus = g_application_get_dbus_connection(G_APPLICATION(app->application));
    if (!bus) return;
    app->notify_reading = TRUE;
    g_dbus_connection_call(bus, "org.freedesktop.systemd1", "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager", "GetUnitFileState",
        g_variant_new("(s)", "octoshield-notify.service"), G_VARIANT_TYPE("(s)"),
        G_DBUS_CALL_FLAGS_NONE, 3000, NULL, desktop_preference_ready, app);
}

static void show_monitoring(App *app, JsonObject *root)
{
    if (!app->collector_toggle) return;
    JsonObject *monitor = object_member(object_member(root, "controls"), "monitor");
    JsonObject *heartbeat = object_member(root, "monitoring");
    const char *state = string_member(monitor, "state", "unknown");
    const char *profile = string_member(object_member(object_member(root, "profiles"), "assignments"), "monitor", NULL);
    g_autofree gchar *summary = g_strdup_printf("%s%s%s", profile ? profile : "", profile ? " · " : "",
        string_member(monitor, "summary", "Collector status unavailable. Inspect the service."));
    adw_action_row_set_subtitle(app->collector_state, summary);
    if (boolean_member_valid(heartbeat, "running"))
        state = boolean_member(heartbeat, "running") ? "active" : "inactive";
    monitoring_choice(app->collector_toggle, state, "monitor", "monitor-disable");
    gint64 when = 0;
    const char *firewall = string_member(heartbeat, "firewall", NULL);
    const char *auth = string_member(heartbeat, "auth", NULL);
    const char *usb = string_member(heartbeat, "usb", NULL);
    g_autoptr(GDateTime) observed = heartbeat && session_integer(heartbeat, "checked_at", &when) && when > 0 ?
        g_date_time_new_from_unix_local(when) : NULL;
    if (observed && firewall && auth && usb) {
        g_autofree gchar *stamp = g_date_time_format(observed, "%x %X");
        g_autofree gchar *counts = g_strdup_printf("Firewall %s  ·  Authentication %s  ·  USB %s\nObserved %s", firewall, auth, usb, stamp);
        gtk_label_set_text(app->monitor_counts, counts);
    } else gtk_label_set_text(app->monitor_counts, "Current alert counts unavailable.");
    if (g_strcmp0(gtk_stack_get_visible_child_name(app->pages), "monitoring") == 0)
        read_desktop_preference(app);
}

static void render_status(App *app, JsonObject *root)
{
    if (app->status_rows == NULL) return;
    app->cache_valid = root != NULL;
    show_monitoring(app, root);
    for (guint i = 0; i < app->status_rows->len; i++)
        update_status_row(g_ptr_array_index(app->status_rows, i), root);
    JsonObject *repairs = object_member(object_member(root, "recovery"), "repairs");
    gboolean repair_available = g_str_equal(string_member(repairs, "state", ""), "partial") &&
        g_utf8_strlen(string_member(repairs, "summary", ""), -1) > 0 && strlen(string_member(repairs, "summary", "")) <= 1024;
    gtk_widget_set_visible(app->repair_action, repair_available);
    gtk_widget_set_visible(app->repair_group, repair_available || g_str_equal(string_member(repairs, "state", ""), "unknown"));
    JsonObject *profiles = object_member(root, "profiles");
    update_catalog(app, array_member(profiles, "catalog"));
    const char *firewall = string_member(object_member(profiles, "assignments"), "firewall", NULL);
    if (firewall != NULL && g_strcmp0(app->firewall_profile, firewall) != 0) {
        g_free(app->firewall_profile);
        app->firewall_profile = g_strdup(firewall);
        if (app->access_profile != NULL && !app->access_profile_initialized) {
            app->access_syncing = TRUE;
            const char *selected = g_str_equal(firewall, "unmanaged") ? "home" : firewall;
            for (guint i = 0; i < app->profile_ids->len; i++)
                if (g_str_equal(g_ptr_array_index(app->profile_ids, i), selected)) gtk_drop_down_set_selected(app->access_profile, i);
            app->access_syncing = FALSE;
            app->access_profile_initialized = TRUE;
        }
        access_invalidate(app, "The recorded firewall assignment changed. Inspect the current firewall before changing permissions; your selected profile and draft are retained.");
    }
    /* The selected destination is retained for a scoped retry. Older caches
     * only had "active", which could also name an unfinished destination. */
    const char *active = string_member(profiles, "global", string_member(profiles, "active", NULL));
    const char *state = string_member(profiles, "state", "unknown");
    if (profiles != NULL && json_object_has_member(profiles, "available") && !boolean_member(profiles, "available"))
        active = NULL;
    if (app->global_profile != NULL && (active == NULL || g_strcmp0(active, app->active_profile) != 0 ||
        selected_profile(app, app->global_profile) == NULL)) {
        adw_message_dialog_set_response_enabled(app->preview, "review", FALSE);
        if (g_strcmp0(active, app->active_profile) != 0)
            adw_message_dialog_set_body(app->preview, "The active profile changed. Cancel and review the current assignments before switching.");
    }
    g_free(app->active_profile);
    app->active_profile = g_strdup(active);
    g_clear_pointer(&app->profile_assignments, json_object_unref);
    JsonObject *assignments = object_member(profiles, "assignments");
    if (assignments != NULL) app->profile_assignments = json_object_ref(assignments);
    profile_actions(app);
    JsonObject *overrides = object_member(profiles, "overrides");
    JsonObject *steps = object_member(profiles, "switch");
    JsonObject *results = object_member(profiles, "results");
    gboolean first = g_strcmp0(active, "unmanaged") == 0;
    gboolean switching = g_str_equal(state, "switch_incomplete") || (steps && json_object_get_size(steps) > 0);
    gboolean incomplete = FALSE;
    g_autoptr(GString) summary = g_string_new(NULL);
    g_autoptr(GString) mixed = g_string_new(NULL);
    for (gsize i = 0; i < G_N_ELEMENTS(main_checks); i++) {
        const char *key = main_checks[i].key;
        const char *name = main_checks[i].short_name;
        const char *outcome = string_member(steps, key, NULL);
        const char *override = string_member(overrides, key, NULL);
        const char *result = string_member(object_member(results, key), "status", "");
        gboolean pending = unfinished_change(result, outcome);
        incomplete |= pending;
        gtk_widget_set_visible(GTK_WIDGET(app->unfinished_rows[i]), pending);
        const char *assignment = string_member(assignments, key, "unknown");
        g_autofree gchar *effect = g_strdup_printf("Assigned to %s. %s", assignment, main_checks[i].effect);
        adw_action_row_set_subtitle(app->restore_rows[i], effect);
        const char *reason = string_member(object_member(results, key), "message", "");
        g_autofree gchar *detail = g_strdup_printf("%s · %s. %s", assignment, outcome ? outcome : result, reason);
        g_autofree gchar *safe = octoshield_text_sanitize(detail, -1);
        adw_action_row_set_subtitle(app->unfinished_rows[i], safe);
        if (outcome != NULL) g_string_append_printf(summary, "%s %s. ", name, outcome);
        if (override != NULL) g_string_append_printf(mixed, "%s%s · %s", mixed->len ? ", " : "", name, override);
    }
    gboolean changed = incomplete || g_str_equal(state, "changes_incomplete");
    const char *badge = switching ? "Switch incomplete" : changed ? "Changes incomplete" :
        g_str_equal(state, "active") ? "Active" : NULL;
    render_profile_cards(app, array_member(profiles, "catalog"), badge);
    g_autofree gchar *name = g_strdup(active);
    if (name != NULL) name[0] = g_ascii_toupper(name[0]);
    g_autofree gchar *title = active == NULL ? g_strdup("Status unavailable") :
        switching ? g_strdup_printf("Switch incomplete · %s", name) :
        first ? g_strdup("No active profile") : g_strdup_printf("%s%s", name, changed ? " · changes incomplete" : "");
    if (active == NULL) g_string_assign(summary, "Check again to verify current settings.");
    else if (switching) g_string_append_printf(summary, "Review the remaining steps for %s.", active);
    else if (first) g_string_append(summary, "Choose a profile to configure your protections.");
    if (active != NULL && mixed->len)
        g_string_append_printf(summary, "%sOverrides: %s", summary->len ? "\n" : "", mixed->str);
    gtk_widget_set_visible(app->unfinished, incomplete);
    gtk_label_set_text(app->overview_title, title);
    gtk_label_set_text(app->overview_summary, summary->str);
    gtk_widget_set_visible(GTK_WIDGET(app->overview_summary), summary->len > 0);
    gtk_button_set_label(app->profile_switch, active == NULL ? "Check again" : first ? "Choose profile" : "Switch profile");
    overview_issues(app);
    if (root != NULL) {
        gint64 checked = json_object_get_int_member(root, "checked_at");
        g_autoptr(GDateTime) when = g_date_time_new_from_unix_local(checked);
        g_autofree gchar *time = when != NULL ? g_date_time_format(when, "%H:%M:%S") : g_strdup("unknown");
        g_autofree gchar *label = g_strdup_printf("Last checked %s", time);
        gtk_label_set_text(app->checked_label, label);
    } else {
        gtk_label_set_text(app->checked_label, "No recent observation");
    }
    if (!app->auth_required) render_usb_status(app, object_member(root, "usb"));
}

/* The directory cannot be replaced by another user; the opened file is then
 * checked itself before its bounded contents are parsed. Never follow links,
 * trust user-writable status, or preserve green indicators after expiry. */
static JsonNode *read_observation_cache(const char *filename, gint64 max_age)
{
    int directory = open("/run/octoshield", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (directory < 0) return NULL;
    struct stat info;
    if (fstat(directory, &info) != 0 || info.st_uid != 0 || info.st_gid != 0 || (info.st_mode & 07777) != 0755) {
        close(directory); return NULL;
    }
    int fd = openat(directory, filename, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    close(directory);
    if (fd < 0) return NULL;
    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != 0 || info.st_gid != 0 ||
        (info.st_mode & 07777) != 0644 || info.st_size < 2 || info.st_size > 262144) {
        close(fd); return NULL;
    }
    g_autofree gchar *data = g_malloc((gsize)info.st_size + 1);
    gsize used = 0;
    while (used < (gsize)info.st_size) {
        ssize_t count = read(fd, data + used, (gsize)info.st_size - used);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) { close(fd); return NULL; }
        used += (gsize)count;
    }
    close(fd); data[used] = '\0';
    g_autoptr(JsonParser) parser = json_parser_new();
    if (!g_utf8_validate(data, (gssize)used, NULL) || memchr(data, '\0', used) != NULL ||
        !json_parser_load_from_data(parser, data, (gssize)used, NULL)) return NULL;
    JsonNode *root = json_parser_get_root(parser);
    if (root == NULL || !JSON_NODE_HOLDS_OBJECT(root)) return NULL;
    JsonObject *object = json_node_get_object(root);
    JsonNode *schema = json_object_get_member(object, "schema");
    JsonNode *checked = json_object_get_member(object, "checked_at");
    if (schema == NULL || checked == NULL || !JSON_NODE_HOLDS_VALUE(schema) || !JSON_NODE_HOLDS_VALUE(checked) ||
        json_node_get_value_type(schema) != G_TYPE_INT64 || json_node_get_value_type(checked) != G_TYPE_INT64 ||
        json_node_get_int(schema) != 1) return NULL;
    gint64 now = g_get_real_time() / G_USEC_PER_SEC;
    gint64 observed = json_node_get_int(checked);
    return observed >= 0 && observed <= now && now - observed <= max_age ? json_node_copy(root) : NULL;
}

static void render_usb_rows(App *app, JsonObject *usb, JsonObject *full)
{
    g_autoptr(JsonObject) observed = json_object_new();
    JsonObject *controls = json_object_new();
    json_object_set_object_member(observed, "controls", controls);
    if (usb != NULL) json_object_set_object_member(controls, "usb", json_object_ref(usb));
    JsonObject *profiles = json_object_new();
    JsonObject *assignments = json_object_new();
    json_object_set_object_member(observed, "profiles", profiles);
    /* A device-only observation cannot clear a failed or skipped profile step. */
    JsonObject *catalog = object_member(full, "profiles");
    static const char *const fields[] = {"available", "results", "switch", "overrides"};
    for (gsize i = 0; catalog != NULL && i < G_N_ELEMENTS(fields); i++) {
        JsonNode *field = json_object_get_member(catalog, fields[i]);
        if (field != NULL) json_object_set_member(profiles, fields[i], json_node_copy(field));
    }
    json_object_set_object_member(profiles, "assignments", assignments);
    json_object_set_string_member(assignments, "usb", app->usb_profile != NULL ? app->usb_profile : "unknown");
    for (guint i = 0; i < app->status_rows->len; i++) {
        StatusRow *row = g_ptr_array_index(app->status_rows, i);
        if (g_str_equal(row->section, "controls") && g_str_equal(row->key, "usb")) update_status_row(row, observed);
    }
}

static gboolean refresh_status(gpointer data)
{
    App *app = data;
    if (app->shutting_down || app->status_rows == NULL ||
        (app->auth_required && !administrator_ready(app) && !app->usb_review_launch)) return G_SOURCE_CONTINUE;
    access_refresh_stamp(app);
    g_autoptr(JsonNode) root = read_observation_cache("status.json", 90);
    if (root != NULL && json_object_get_int_member(json_node_get_object(root), "checked_at") < app->status_not_before)
        g_clear_pointer(&root, json_node_unref);
    render_status(app, root != NULL ? json_node_get_object(root) : NULL);
    if (app->auth_required) {
        g_autoptr(JsonNode) usb_snapshot = read_observation_cache("usb.json", 10);
        if (usb_snapshot != NULL && json_object_get_int_member(json_node_get_object(usb_snapshot), "checked_at") < app->usb_status_not_before)
            g_clear_pointer(&usb_snapshot, json_node_unref);
        JsonObject *usb = usb_snapshot != NULL ? object_member(json_node_get_object(usb_snapshot), "usb") : NULL;
        render_usb_status(app, usb);
        render_usb_rows(app, usb, root != NULL ? json_node_get_object(root) : NULL);
        overview_issues(app);
    }
    return G_SOURCE_CONTINUE;
}

static void refresh_clicked(GtkButton *button, gpointer data)
{
    App *app = data;
    if (!administrator_ready(app) || app->shutting_down) return;
    const char *page = gtk_stack_get_visible_child_name(app->pages);
    if (g_strcmp0(page, "office") == 0) access_refresh_clicked(button, app);
    else if (g_strcmp0(page, "privacy") == 0) connections_refresh_clicked(button, app);
    else if (g_strcmp0(page, "diagnostics") == 0 && app->diagnostics_topic != NULL) {
        inspect_diagnostics(app, app->diagnostics_topic, 0, *app->diagnostics_target ? app->diagnostics_target : NULL);
    } else {
        const char *args[] = {"inspect"};
        start_action_full(app, "Check protections", NULL, TRUE, FALSE, G_N_ELEMENTS(args), args, TRUE);
    }
}

static void handle_data_log(App *app, const char *text)
{
    if (app->operation == NULL) return;
    g_autoptr(JsonParser) parser = json_parser_new();
    if (!json_parser_load_from_data(parser, text, -1, NULL)) return;
    JsonNode *node = json_parser_get_root(parser);
    if (node == NULL) return;
    if (app->operation->inspection == USB_DEVICES_INSPECTION) {
        if (JSON_NODE_HOLDS_ARRAY(node)) show_usb_devices(app, json_node_get_array(node));
        else if (JSON_NODE_HOLDS_OBJECT(node)) show_usb_devices(app, array_member(json_node_get_object(node), "devices"));
        app->usb_inventory = TRUE;
        app->operation->data_seen = TRUE;
        return;
    }
    if (!JSON_NODE_HOLDS_OBJECT(node)) return;
    JsonObject *root = json_node_get_object(node);
    const char *kind = string_member(root, "kind", "");
    if (app->operation->inspection == ACTIVITY_INSPECTION && g_str_equal(kind, "activity")) {
        app->operation->data_seen = show_activity(app, root); return;
    }
    if (app->operation->inspection == USB_SAVED_INSPECTION && g_str_equal(kind, "usb")) {
        app->operation->data_seen = show_usb_saved(app, root); return;
    }
    if (app->operation->inspection == ACCESS_INSPECTION && g_str_equal(kind, "access")) {
        app->operation->data_seen = show_access(app, root); return;
    }
    if (app->operation->inspection == CONNECTIONS_INSPECTION && g_str_equal(kind, "connections")) {
        app->operation->data_seen = show_connections(app, root); return;
    }
    if (app->operation->inspection == DIAGNOSTICS_INSPECTION && g_str_equal(kind, "diagnostics")) {
        app->operation->data_seen = show_diagnostics(app, root); return;
    }
    if (app->operation->inspection == CONTAINER_PLAN_INSPECTION && g_str_equal(kind, "container-plan")) {
        app->operation->data_seen = show_container_plan(app, root); return;
    }
    if (app->operation->inspection == RELEASE_INSPECTION) {
        const char *latest = string_member(root, "latest", "");
        const char *platform = string_member(root, "platform", "");
        const char *message = string_member(root, "message", "Unable to determine the latest package.");
        g_autofree gchar *label = *latest ? g_strdup_printf("Latest version %s\n%s", latest, message) : g_strdup(message);
        release_reset(app, label);
        if (boolean_member(root, "available") && g_str_equal(string_member(root, "status", ""), "available") &&
            (g_str_equal(platform, "ubuntu24.04/amd64") || g_str_equal(platform, "ubuntu26.04/amd64")) &&
            g_regex_match_simple("^[0-9]+[.][0-9]+[.][0-9]+\\z", latest, 0, 0)) {
            g_autofree gchar *url = g_strdup_printf("https://github.com/octoleo/octoshield/releases/download/v%s/octoshield_%s_%.11s_amd64.deb",
                                                    latest, latest, platform);
            if (g_str_equal(url, string_member(root, "download_url", ""))) {
                gtk_link_button_set_uri(app->update_link, url);
                gtk_button_set_label(GTK_BUTTON(app->update_link), "Download Debian package");
            }
        }
        app->operation->data_seen = TRUE;
    } else if (app->operation->inspection == PROFILE_INSPECTION) {
        const char *id = string_member(root, "id", NULL);
        if (id == NULL || g_strcmp0(id, app->operation->profile_target) != 0) return;
        if (app->operation->editor_revision != app->editor_revision || g_strcmp0(id, selected_profile(app, app->edit_profile)) != 0) {
            app->operation->data_seen = TRUE; /* Valid reply for an earlier selection. */
            return;
        }
        GString *configuration = g_string_new(NULL);
        g_string_append_printf(configuration, "Saved profile: %s\n", string_member(root, "name", id));
        JsonArray *assigned = array_member(root, "assigned");
        g_autoptr(GString) scope = g_string_new(NULL);
        for (guint i = 0; i < G_N_ELEMENTS(main_checks); i++) {
            const char *control = main_checks[i].key;
            gboolean used = g_strcmp0(string_member(app->profile_assignments, control, NULL), id) == 0;
            if (assigned) {
                used = FALSE;
                for (guint j = 0; j < json_array_get_length(assigned); j++) {
                    JsonNode *item = json_array_get_element(assigned, j);
                    if (JSON_NODE_HOLDS_VALUE(item) && json_node_get_value_type(item) == G_TYPE_STRING &&
                        g_strcmp0(json_node_get_string(item), control) == 0) used = TRUE;
                }
            }
            if (used) g_string_append_printf(scope, "%s%s", scope->len ? ", " : "In use by ", main_checks[i].title);
        }
        gtk_label_set_text(app->editor_scope, scope->len ? scope->str : "Edits are saved without switching profiles.");
        gtk_button_set_label(GTK_BUTTON(app->profile_save), scope->len ? "Review and apply changes" : "Save profile");
        JsonObject *reviews = object_member(root, "reviews");
        gtk_expander_set_child(app->editor_usb, text_label(string_member(reviews, "usb", "Saved devices unavailable."), NULL));
        gtk_expander_set_child(app->editor_connections, text_label(string_member(reviews, "network", "Saved choices unavailable."), NULL));
        JsonObject *original = object_member(object_member(root, "original"), "services");
        gboolean complete = preference_order(app, array_member(root, "fields"));
        GHashTableIter iter;
        gpointer key;
        gpointer value;
        g_hash_table_iter_init(&iter, app->setting_choices);
        while (g_hash_table_iter_next(&iter, &key, &value)) {
            g_auto(GStrv) path = g_strsplit(key, ".", 2);
            JsonObject *section = object_member(root, path[0]);
            JsonNode *setting = section != NULL ? json_object_get_member(section, path[1]) : NULL;
            gboolean service = g_str_has_prefix(key, "services.");
            guint selection = service ? 3U : 2U;
            const char *description = "unknown";
            if (setting != NULL && JSON_NODE_HOLDS_VALUE(setting)) {
                if (!service && json_node_get_value_type(setting) == G_TYPE_BOOLEAN) {
                    selection = json_node_get_boolean(setting) ? 0 : 1;
                    description = selection == 0 ? "enabled" : "disabled";
                } else if (service && json_node_get_value_type(setting) == G_TYPE_STRING) {
                    description = json_node_get_string(setting);
                    selection = g_str_equal(description, "enabled") ? 0 : g_str_equal(description, "disabled") ? 1 : g_str_equal(description, "baseline") ? 2 : 3;
                }
            }
            const char *saved = service ? (selection < 3 ? description : NULL) :
                                (selection == 0 ? "true" : selection == 1 ? "false" : NULL);
            g_object_set_data_full(G_OBJECT(value), "saved-value", g_strdup(saved), g_free);
            /* A nonempty GtkDropDown may automatically select its first item.
             * Only offer choices when the corresponding saved value exists. */
            gtk_drop_down_set_model(value, saved ? g_object_get_data(G_OBJECT(value), "choices") : NULL);
            if (saved) gtk_drop_down_set_selected(value, selection);
            if (!saved) complete = FALSE;
            if (service) {
                const char *state = string_member(original, path[1], NULL);
                g_autofree gchar *subtitle = state ? g_strdup_printf("Original Ubuntu setting · %s", state) : NULL;
                adw_action_row_set_subtitle(g_object_get_data(G_OBJECT(value), "row"), subtitle);
            }
        }
        JsonArray *rules = array_member(object_member(root, "firewall"), "rules");
        g_string_append_printf(configuration, "\nSaved firewall exceptions: %u\n", rules != NULL ? json_array_get_length(rules) : 0);
        if (rules != NULL) for (guint i = 0; i < json_array_get_length(rules); i++) {
            JsonNode *rule_node = json_array_get_element(rules, i);
            if (!JSON_NODE_HOLDS_OBJECT(rule_node)) continue;
            JsonObject *rule = json_node_get_object(rule_node);
            JsonNode *port = json_object_get_member(rule, "port");
            gint64 number = port != NULL && JSON_NODE_HOLDS_VALUE(port) && json_node_get_value_type(port) == G_TYPE_INT64 ? json_node_get_int(port) : 0;
            JsonNode *expires_node = json_object_get_member(rule, "expires_at");
            gint64 expires = expires_node != NULL && JSON_NODE_HOLDS_VALUE(expires_node) && json_node_get_value_type(expires_node) == G_TYPE_INT64 ? json_node_get_int(expires_node) : -1;
            g_autoptr(GDateTime) when = expires > 0 ? g_date_time_new_from_unix_local(expires) : NULL;
            g_autofree gchar *expiry = when != NULL ? g_date_time_format(when, "%Y-%m-%d %H:%M") : g_strdup(expires == 0 ? "no expiry" : "expiry unknown");
            g_string_append_printf(configuration, "%s: %s port %" G_GINT64_FORMAT " from %s on %s · %s%s\n", string_member(rule, "id", "unknown"), string_member(rule, "protocol", "unknown"), number, string_member(rule, "source", "unknown"), string_member(rule, "interface", "unknown"), expiry, expires > 0 ? " or earlier on firewall reload/reboot" : "");
        }
        gtk_widget_set_visible(app->profile_fields, complete);
        if (!complete) gtk_label_set_text(app->editor_scope, "Some settings could not be read. Go back and reopen this profile.");
        gtk_label_set_text(app->profile_details, configuration->str);
        g_string_free(configuration, TRUE);
        app->operation->data_seen = TRUE;
    }
}

static void profile_choice_changed(GObject *selector, GParamSpec *property, gpointer data)
{
    (void)property;
    App *app = data;
    if (app->access_syncing || app->global_profile != GTK_DROP_DOWN(selector) || app->preview == NULL) return;
    const char *original = g_object_get_data(G_OBJECT(app->preview), "original-profile");
    adw_message_dialog_set_response_enabled(app->preview, "review",
        app->active_profile != NULL && g_strcmp0(original, app->active_profile) == 0 &&
        selected_profile(app, app->global_profile) != NULL);
}

static void profile_switch_response(AdwMessageDialog *dialog, const char *response, gpointer data)
{
    App *app = data;
    if (app->preview != dialog || app->global_profile == NULL) return;
    GtkDropDown *selector = app->global_profile;
    app->global_profile = NULL;
    app->preview = NULL;
    g_ptr_array_remove(app->profile_selectors, selector);
    if (g_str_equal(response, "review") && administrator_ready(app) && !app->shutting_down) {
        const char *original = g_object_get_data(G_OBJECT(dialog), "original-profile");
        if (app->active_profile == NULL || g_strcmp0(original, app->active_profile) != 0 || selected_profile(app, selector) == NULL)
            toast(app, "Profiles changed. Choose a profile again.");
        else {
            ProfileBinding binding = {.app = app, .command = PROFILE_APPLY, .profile = selector};
            profile_clicked(NULL, &binding);
        }
    }
    update_actions(app);
}

static void switch_profile_clicked(GtkButton *button, gpointer data)
{
    App *app = data;
    if (app->operation != NULL || app->preview != NULL || !administrator_ready(app) || app->shutting_down) return;
    if (app->active_profile == NULL) {
        refresh_clicked(button, app);
        return;
    }
    AdwMessageDialog *dialog = ADW_MESSAGE_DIALOG(adw_message_dialog_new(app->window,
        gtk_button_get_label(button), "Review firewall, USB, connection privacy, services and monitoring before applying. Switching profiles replaces individual assignments and may disconnect devices or services."));
    app->preview = dialog;
    g_object_set_data_full(G_OBJECT(dialog), "original-profile", g_strdup(app->active_profile), g_free);
    app->global_profile = GTK_DROP_DOWN(profile_selector(app));
    g_ptr_array_remove(app->operation_widgets, app->global_profile);
    guint index;
    if (!g_ptr_array_find_with_equal_func(app->profile_ids, app->active_profile, g_str_equal, &index)) {
        gtk_string_list_append(GTK_STRING_LIST(gtk_drop_down_get_model(app->global_profile)), "Choose a profile…");
        index = app->profile_ids->len;
    }
    gtk_drop_down_set_selected(app->global_profile, index);
    gtk_accessible_update_property(GTK_ACCESSIBLE(app->global_profile), GTK_ACCESSIBLE_PROPERTY_LABEL, "Destination profile", -1);
    adw_message_dialog_set_extra_child(dialog, GTK_WIDGET(app->global_profile));
    adw_message_dialog_add_responses(dialog, "cancel", "Cancel", "review", "Review changes", NULL);
    adw_message_dialog_set_default_response(dialog, "cancel");
    adw_message_dialog_set_close_response(dialog, "cancel");
    adw_message_dialog_set_response_appearance(dialog, "review", ADW_RESPONSE_SUGGESTED);
    g_signal_connect(dialog, "response", G_CALLBACK(profile_switch_response), app);
    g_signal_connect(app->global_profile, "notify::selected", G_CALLBACK(profile_choice_changed), app);
    profile_choice_changed(G_OBJECT(app->global_profile), NULL, app);
    update_actions(app);
    gtk_window_present(GTK_WINDOW(dialog));
}

static void finish_review_navigation(GObject *stack, GParamSpec *property, gpointer data)
{
    (void)property;
    App *app = data;
    if (!gtk_stack_get_transition_running(GTK_STACK(stack)) && app->review_focus != NULL &&
        app->operation == NULL && app->private_refresh == 0 && administrator_ready(app)) focus_reviewed_row(app);
}

static void build_overview(App *app)
{
    g_signal_connect(app->pages, "notify::transition-running", G_CALLBACK(finish_review_navigation), app);
    GtkWidget *page = page_new(app, "overview", "Overview", "Current protection and actions that need your attention.");
    GtkWidget *hero = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 16);
    gtk_widget_add_css_class(hero, "shield-hero");
    gtk_box_append(GTK_BOX(hero), brand_widget(app, 52, 60));
    GtkWidget *copy = gtk_box_new(GTK_ORIENTATION_VERTICAL, 5);
    gtk_widget_set_hexpand(copy, TRUE);
    app->overview_title = GTK_LABEL(text_label("Reading current status…", "title-2"));
    app->overview_issues = GTK_LABEL(text_label("", "heading"));
    app->overview_summary = GTK_LABEL(text_label("", NULL));
    app->checked_label = GTK_LABEL(text_label("", "dim-label"));
    gtk_box_append(GTK_BOX(copy), GTK_WIDGET(app->overview_title));
    gtk_box_append(GTK_BOX(copy), GTK_WIDGET(app->overview_issues));
    gtk_box_append(GTK_BOX(copy), GTK_WIDGET(app->overview_summary));
    gtk_box_append(GTK_BOX(copy), GTK_WIDGET(app->checked_label));
    gtk_box_append(GTK_BOX(hero), copy);
    app->profile_switch = GTK_BUTTON(gtk_button_new_with_label("Check again"));
    gtk_widget_set_valign(GTK_WIDGET(app->profile_switch), GTK_ALIGN_CENTER);
    gtk_widget_add_css_class(GTK_WIDGET(app->profile_switch), "suggested-action");
    g_signal_connect(app->profile_switch, "clicked", G_CALLBACK(switch_profile_clicked), app);
    g_ptr_array_add(app->operation_widgets, app->profile_switch);
    gtk_box_append(GTK_BOX(hero), GTK_WIDGET(app->profile_switch));
    gtk_box_append(GTK_BOX(page), hero);

    GtkWidget *group = group_new(page, "Protection", NULL);
    for (gsize i = 0; i < G_N_ELEMENTS(main_checks); i++)
        group_add(group, status_row(app, "controls", main_checks[i].key, main_checks[i].title));
    app->overview_rows = G_N_ELEMENTS(main_checks);
    group = group_new(page, "Additional checks", NULL);
    group_add(group, status_row(app, "controls", "updates", "Security updates"));
    group_add(group, status_row(app, "controls", "apparmor", "Application confinement"));
    static const char *const exposure[][2] = {{"secure_boot", "Secure Boot"}, {"disk_encryption", "System storage encryption"}, {"thunderbolt", "Thunderbolt / USB4 and DMA protection"}, {"containers", "Docker published ports"}, {"forwarding", "Network forwarding"}};
    for (gsize i = 0; i < G_N_ELEMENTS(exposure); i++)
        group_add(group, status_row(app, "exposures", exposure[i][0], exposure[i][1]));
}

static void edit_profile_changed(GObject *object, GParamSpec *property, gpointer data)
{
    (void)object; (void)property;
    App *app = data;
    if (app->access_syncing || app->profile_ids == NULL) return;
    app->editor_revision++;
    reset_profile_choices(app);
    profile_actions(app);
    gtk_label_set_text(app->profile_details, selected_profile(app, app->edit_profile) != NULL ?
        "Open the editor to view saved settings." : "Choose a profile to continue.");
}

static void profile_card_action(GtkButton *button, gpointer data)
{
    App *app = data;
    const char *action = g_object_get_data(G_OBJECT(button), "action");
    const char *id = g_object_get_data(G_OBJECT(button), "profile");
    if (app->operation != NULL || app->preview != NULL || !administrator_ready(app)) return;
    if (g_str_equal(action, "back")) {
        if (!confirm_leave(app, "protections")) leave_editor(app, NULL);
        return;
    }
    if (g_str_equal(action, "current")) {
        if (!app->active_profile || g_str_equal(app->active_profile, "unmanaged")) {
            toast(app, "Choose a current profile on Overview first.");
            return;
        }
        const char *args[] = {"profile", "apply", app->active_profile, id};
        start_action(app, "Use current profile", NULL, TRUE, TRUE, G_N_ELEMENTS(args), args);
        return;
    }
    if (g_str_equal(action, "details")) {
        if (app->access_edit_id && g_strcmp0(app->access_edit_profile, selected_profile(app, app->edit_profile))) {
            toast(app, "Finish the pending firewall edit before reviewing a different profile.");
            return;
        }
        if (!confirm_leave(app, "profile-firewall")) leave_editor(app, "profile-firewall");
        return;
    }
    guint index;
    if (!g_ptr_array_find_with_equal_func(app->profile_ids, id, g_str_equal, &index)) return;
    gtk_drop_down_set_selected(app->edit_profile, index);
    GtkWidget *menu = gtk_widget_get_ancestor(GTK_WIDGET(button), GTK_TYPE_POPOVER);
    if (menu) gtk_popover_popdown(GTK_POPOVER(menu));
    if (g_str_equal(action, "copy")) {
        gtk_check_button_set_active(app->transfer, FALSE);
        gtk_expander_set_expanded(app->create_group, TRUE);
        gtk_widget_grab_focus(GTK_WIDGET(app->profile_name));
    } else if (g_str_equal(action, "edit")) {
        open_profile_editor(app, id);
    } else {
        ProfileBinding binding = {.app = app, .profile = app->edit_profile,
            .command = g_str_equal(action, "apply") ? PROFILE_APPLY : PROFILE_DELETE};
        profile_clicked(NULL, &binding);
    }
}

static GtkWidget *profile_action_button(App *app, const char *label, const char *action, const char *id)
{
    GtkWidget *button = gtk_button_new_with_label(label);
    g_object_set_data(G_OBJECT(button), "action", (gpointer)action);
    g_object_set_data_full(G_OBJECT(button), "profile", g_strdup(id), g_free);
    g_signal_connect(button, "clicked", G_CALLBACK(profile_card_action), app);
    return button;
}

/* Reuse rows on every quiet status poll. Replace them only if the catalog changes. */
static void render_profile_cards(App *app, JsonArray *catalog, const char *badge)
{
    if (app->profile_cards == NULL) return;
    for (guint i = 0; i < app->profile_ids->len; i++) {
        const char *id = g_ptr_array_index(app->profile_ids, i);
        GtkListBoxRow *row = gtk_list_box_get_row_at_index(app->profile_cards, (int)i);
        if (row && g_strcmp0(id, g_object_get_data(G_OBJECT(row), "profile")) != 0) {
            while ((row = gtk_list_box_get_row_at_index(app->profile_cards, (int)i)) != NULL)
                gtk_list_box_remove(app->profile_cards, GTK_WIDGET(row));
        }
        if (!row) {
            GtkWidget *buttons = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
            gtk_box_append(GTK_BOX(buttons), profile_action_button(app, "Edit", "edit", id));
            gtk_box_append(GTK_BOX(buttons), profile_action_button(app, "Apply", "apply", id));
            GtkWidget *more = gtk_menu_button_new();
            gtk_menu_button_set_label(GTK_MENU_BUTTON(more), "More");
            GtkWidget *popover = gtk_popover_new();
            GtkWidget *items = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
            gtk_box_append(GTK_BOX(items), profile_action_button(app, "Copy profile", "copy", id));
            GtkWidget *remove = profile_action_button(app, "Delete profile…", "delete", id);
            gtk_box_append(GTK_BOX(items), remove);
            gtk_popover_set_child(GTK_POPOVER(popover), items);
            gtk_menu_button_set_popover(GTK_MENU_BUTTON(more), popover);
            gtk_box_append(GTK_BOX(buttons), more);
            row = GTK_LIST_BOX_ROW(control_row("", NULL, buttons));
            g_object_set_data(G_OBJECT(row), "delete", remove);
            g_object_set_data_full(G_OBJECT(row), "profile", g_strdup(id), g_free);
            gtk_list_box_append(app->profile_cards, GTK_WIDGET(row));
        }
        gtk_widget_set_sensitive(g_object_get_data(G_OBJECT(row), "delete"), profile_removable(app, id));
        g_autofree gchar *title = badge && g_strcmp0(id, app->active_profile) == 0 ?
            g_strdup_printf("%s · %s", id, badge) : g_strdup(id);
        title[0] = g_ascii_toupper(title[0]);
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), title);
        if (gtk_widget_get_visible(app->profile_editor) && gtk_drop_down_get_selected(app->edit_profile) == i)
            gtk_label_set_text(app->editor_title, title);
        const char *summary = "Edit to view saved settings";
        if (catalog != NULL && i < json_array_get_length(catalog)) {
            JsonNode *entry = json_array_get_element(catalog, i);
            if (JSON_NODE_HOLDS_OBJECT(entry) && g_strcmp0(id, string_member(json_node_get_object(entry), "id", NULL)) == 0)
                summary = string_member(json_node_get_object(entry), "summary", summary);
        }
        adw_action_row_set_subtitle(ADW_ACTION_ROW(row), summary);
    }
    GtkListBoxRow *extra;
    while ((extra = gtk_list_box_get_row_at_index(app->profile_cards, (int)app->profile_ids->len)) != NULL)
        gtk_list_box_remove(app->profile_cards, GTK_WIDGET(extra));
}

static void build_protections(App *app)
{
    GtkWidget *page = page_new(app, "protections", "Profiles & protection", "Choose a profile or change individual protections.");
    GtkWidget *list = gtk_box_new(GTK_ORIENTATION_VERTICAL, 14);
    app->profile_list = list;
    gtk_box_append(GTK_BOX(page), list);
    app->profile_cards = GTK_LIST_BOX(gtk_list_box_new());
    gtk_list_box_set_selection_mode(app->profile_cards, GTK_SELECTION_NONE);
    gtk_widget_add_css_class(GTK_WIDGET(app->profile_cards), "boxed-list");
    gtk_box_append(GTK_BOX(list), GTK_WIDGET(app->profile_cards));
    g_ptr_array_add(app->operation_widgets, app->profile_cards);
    app->create_group = GTK_EXPANDER(gtk_expander_new("Create profile"));
    gtk_widget_add_css_class(GTK_WIDGET(app->create_group), "shield-card");
    gtk_box_append(GTK_BOX(list), GTK_WIDGET(app->create_group));
    GtkWidget *create = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_expander_set_child(app->create_group, create);
    GtkWidget *group = group_new(create, "", "Names start with a lowercase letter. Use up to 32 lowercase letters, digits or hyphens.");
    app->edit_profile = GTK_DROP_DOWN(profile_selector(app));
    group_add(group, control_row("Start from", NULL, GTK_WIDGET(app->edit_profile)));
    GtkWidget *name = input_row(group, "New profile name");
    app->profile_name = GTK_EDITABLE(name);
    app->transfer = GTK_CHECK_BUTTON(gtk_check_button_new_with_label("Also transfer permissions"));
    group_add(group, control_row("Copy preferences", "Optional transfers include USB trust, incoming permissions and connection exceptions. Review them before saving.", GTK_WIDGET(app->transfer)));
    app->profile_create = profile_button(app, "Create profile", PROFILE_CREATE, app->edit_profile, NULL);
    app->profile_issue = GTK_LABEL(text_label("", "error"));
    gtk_box_append(GTK_BOX(create), GTK_WIDGET(app->profile_issue));
    gtk_widget_add_css_class(app->profile_create, "suggested-action");
    gtk_widget_set_halign(app->profile_create, GTK_ALIGN_END);
    gtk_box_append(GTK_BOX(create), app->profile_create);
    g_signal_connect_swapped(name, "changed", G_CALLBACK(profile_actions), app);

    GtkWidget *editor = gtk_box_new(GTK_ORIENTATION_VERTICAL, 14);
    app->profile_editor = editor;
    gtk_box_append(GTK_BOX(page), editor);
    gtk_widget_set_visible(editor, FALSE);
    GtkWidget *toolbar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_append(GTK_BOX(toolbar), profile_action_button(app, "Back", "back", NULL));
    app->editor_title = GTK_LABEL(text_label("", "title-3"));
    gtk_widget_set_hexpand(GTK_WIDGET(app->editor_title), TRUE);
    gtk_box_append(GTK_BOX(toolbar), GTK_WIDGET(app->editor_title));
    app->profile_save = gtk_button_new_with_label("Save profile");
    g_signal_connect(app->profile_save, "clicked", G_CALLBACK(save_preferences), app);
    gtk_widget_add_css_class(app->profile_save, "suggested-action");
    gtk_box_append(GTK_BOX(toolbar), app->profile_save);
    gtk_box_append(GTK_BOX(editor), toolbar);
    app->editor_scope = GTK_LABEL(text_label("", "dim-label"));
    gtk_box_append(GTK_BOX(editor), GTK_WIDGET(app->editor_scope));
    GtkWidget *edit = gtk_box_new(GTK_ORIENTATION_VERTICAL, 14);
    app->profile_fields = edit;
    gtk_box_append(GTK_BOX(editor), edit);
    g_ptr_array_add(app->operation_widgets, edit);
    group = group_new(edit, "Firewall & connections", "Office and Home start with trusted automatic connections. Conference and Public start with these off. All four presets are editable.");
    group_add(group, control_row("Incoming permissions", NULL, profile_action_button(app, "Review rules", "details", "office")));
    app->editor_connections = GTK_EXPANDER(gtk_expander_new("Review connections"));
    group_add(group, GTK_WIDGET(app->editor_connections));
    static const char *const boolean_choices[] = {"Enabled", "Disabled", NULL};
    static const char *const service_choices[] = {"Enabled", "Disabled", "Original Ubuntu setting", NULL};
    for (gsize i = 0; i < G_N_ELEMENTS(profile_settings); i++) {
        const char *key = profile_settings[i][0];
        if (g_str_has_prefix(key, "services.") && (!i || !g_str_has_prefix(profile_settings[i - 1][0], "services."))) {
            group = group_new(edit, "USB devices", NULL);
            app->editor_usb = GTK_EXPANDER(gtk_expander_new("Review devices"));
            group_add(group, GTK_WIDGET(app->editor_usb));
            group = group_new(edit, "Services", "Office and Home originally keep Ubuntu’s printing and Bluetooth settings. Conference and Public disable them. Disabling Bluetooth, SSH or remote desktop may disconnect input or remote access.");
        } else if (g_str_equal(key, "monitor.enabled")) group = group_new(edit, "Monitoring", NULL);
        GtkDropDown *choice = GTK_DROP_DOWN(gtk_drop_down_new(NULL, NULL));
        const char *const *values = g_str_has_prefix(key, "services.") ? service_choices : boolean_choices;
        g_object_set_data_full(G_OBJECT(choice), "choices", gtk_string_list_new(values), g_object_unref);
        g_hash_table_insert(app->setting_choices, (gpointer)key, choice);
        GtkWidget *row = control_row(profile_settings[i][1], NULL, GTK_WIDGET(choice));
        g_object_set_data(G_OBJECT(choice), "row", row);
        g_signal_connect_swapped(choice, "notify::selected", G_CALLBACK(preference_changed), app);
        group_add(group, row);
    }
    app->profile_details = GTK_LABEL(text_label("", "dim-label"));
    gtk_label_set_selectable(app->profile_details, TRUE);
    g_signal_connect(app->edit_profile, "notify::selected", G_CALLBACK(edit_profile_changed), app);
    GtkWidget *details = gtk_expander_new("Saved permissions and details");
    gtk_expander_set_child(GTK_EXPANDER(details), GTK_WIDGET(app->profile_details));
    gtk_box_append(GTK_BOX(editor), details);
    render_profile_cards(app, NULL, NULL);
    GtkWidget *advanced = gtk_expander_new("Advanced options");
    app->assignments = GTK_EXPANDER(advanced);
    gtk_widget_add_css_class(advanced, "shield-card");
    GtkWidget *settings_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_widget_set_margin_top(settings_box, 12);
    gtk_expander_set_child(app->assignments, settings_box);
    gtk_box_append(GTK_BOX(list), advanced);
    gtk_box_append(GTK_BOX(settings_box), text_label("Individual assignments", "title-3"));
    for (gsize i = 0; i < G_N_ELEMENTS(main_checks); i++) {
        const char *key = main_checks[i].key;
        group = group_new(settings_box, "", NULL);
        group_add(group, status_row(app, "controls", key, main_checks[i].title));
        GtkDropDown *selector = GTK_DROP_DOWN(profile_selector(app));
        GtkWidget *buttons = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
        gtk_box_append(GTK_BOX(buttons), GTK_WIDGET(selector));
        gtk_box_append(GTK_BOX(buttons), profile_button(app, "Apply", PROFILE_APPLY, selector, key));
        group_add(group, control_row("Use another profile", NULL, buttons));
        buttons = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
        gtk_box_append(GTK_BOX(buttons), profile_action_button(app, "Use current profile", "current", key));
        gtk_box_append(GTK_BOX(buttons), profile_button(app, "Restore original settings", PROFILE_RESTORE, NULL, key));
        group_add(group, control_row("Remove override", NULL, buttons));
    }
    page = list;
    group = group_new(page, "Baseline protection", "These independent controls stay in place when switching environments.");
    static const char *const baseline[][3] = {{"updates", "Security updates", "software-update-available-symbolic"}, {"apparmor", "Application confinement", "security-high-symbolic"}};
    for (gsize i = 0; i < G_N_ELEMENTS(baseline); i++) {
        group_add(group, status_row(app, "controls", baseline[i][0], baseline[i][1]));
        group_add(group, action_row(app, baseline[i][0], "Activate", baseline[i][2]));
    }
    group = group_new(page, "Your GNOME session", "Desktop settings are changed as your normal user and have their own private baseline.");
    group_add(group, action_row(app, "desktop-apply", "Review…", "system-lock-screen-symbolic"));
    group_add(group, action_row(app, "desktop-status", "Inspect", "dialog-information-symbolic"));
    group_add(group, action_row(app, "desktop-restore", "Restore…", "edit-undo-symbolic"));
    GtkWidget *accounts = gtk_button_new_with_label("Open Accounts");
    g_signal_connect(accounts, "clicked", G_CALLBACK(accounts_clicked), app);
    g_ptr_array_add(app->operation_widgets, accounts);
    group_add(group, control_row("Change your password", "Use GNOME Accounts. OctoShield never receives or stores your password.", accounts));
}

static gchar *usb_preferences_path(void)
{
    return g_build_filename(g_get_user_config_dir(), "octoshield", "preferences.ini", NULL);
}

static gboolean usb_automatic_preference(void)
{
    g_autofree gchar *path = usb_preferences_path();
    g_autoptr(GKeyFile) settings = g_key_file_new();
    g_autoptr(GError) error = NULL;
    if (!g_key_file_load_from_file(settings, path, G_KEY_FILE_NONE, NULL)) return TRUE;
    gboolean enabled = g_key_file_get_boolean(settings, "USB", "automatic-prompts", &error);
    return error != NULL ? TRUE : enabled;
}

static void usb_automatic_changed(GObject *object, GParamSpec *property, gpointer data)
{
    (void)property;
    App *app = data;
    gboolean enabled = gtk_switch_get_active(GTK_SWITCH(object));
    if (enabled == app->usb_automatic) return;
    g_autofree gchar *path = usb_preferences_path();
    g_autofree gchar *directory = g_path_get_dirname(path);
    g_autoptr(GError) error = NULL;
    struct stat info;
    gboolean safe = g_mkdir_with_parents(directory, 0700) == 0 && lstat(directory, &info) == 0 &&
        S_ISDIR(info.st_mode) && info.st_uid == getuid() && chmod(directory, 0700) == 0;
    if (safe && lstat(path, &info) == 0) safe = S_ISREG(info.st_mode) && info.st_uid == getuid() && info.st_nlink == 1;
    g_autoptr(GKeyFile) settings = g_key_file_new();
    if (safe) {
        g_key_file_load_from_file(settings, path, G_KEY_FILE_KEEP_COMMENTS, NULL);
        g_key_file_set_boolean(settings, "USB", "automatic-prompts", enabled);
        gsize size = 0;
        g_autofree gchar *contents = g_key_file_to_data(settings, &size, NULL);
        safe = g_file_set_contents_full(path, contents, (gssize)size,
            G_FILE_SET_CONTENTS_CONSISTENT | G_FILE_SET_CONTENTS_DURABLE, 0600, &error);
    }
    if (!safe) {
        gtk_switch_set_active(GTK_SWITCH(object), app->usb_automatic);
        show_error(app, "Unable to save USB prompt preference", error != NULL ? error->message : "The preference location must be a private directory owned by your user.");
        return;
    }
    app->usb_automatic = enabled;
    if (!enabled) g_hash_table_remove_all(app->usb_requested);
}

static void usb_activation_clicked(GtkButton *button, gpointer data)
{
    App *app = data;
    if (app->usb_activation) {
        Binding binding = {.app = app, .action = find_action("usb-policy")};
        fixed_action_clicked(button, &binding);
    } else {
        const char *review = g_object_get_data(G_OBJECT(button), "usb-review");
        if (review != NULL) {
            g_autofree gchar *message = g_strdup_printf("%s\n\n%s", review, app->usb_cache_valid ?
                "Compare the connected devices with remembered approvals. Block an unwanted connection, or forget a saved permission." :
                "Inspect USBGuard with the administrator who manages this computer. Refresh after resolving the difference.");
            show_error(app, "Review USB changes", message);
        } else refresh_clicked(button, app);
    }
}

static GtkListBox *usb_list(GtkWidget *page)
{
    GtkWidget *list = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(list), GTK_SELECTION_NONE);
    gtk_widget_add_css_class(list, "boxed-list");
    gtk_box_append(GTK_BOX(page), list);
    return GTK_LIST_BOX(list);
}

static void build_usb(App *app)
{
    GtkWidget *page = page_new(app, "usb", "USB devices", "Review unfamiliar devices before allowing access. Device names alone cannot prove identity.");
    GtkWidget *group = group_new(page, "Protection", NULL);
    GtkWidget *status = status_row(app, "controls", "usb", "USB authorization");
    app->usb_action = GTK_BUTTON(gtk_button_new_with_label("Retry"));
    gtk_widget_set_valign(GTK_WIDGET(app->usb_action), GTK_ALIGN_CENTER);
    gtk_widget_add_css_class(GTK_WIDGET(app->usb_action), "suggested-action");
    g_signal_connect(app->usb_action, "clicked", G_CALLBACK(usb_activation_clicked), app);
    g_ptr_array_add(app->operation_widgets, app->usb_action);
    adw_action_row_add_suffix(ADW_ACTION_ROW(status), GTK_WIDGET(app->usb_action));
    group_add(group, status);
    app->usb_pending = GTK_LABEL(text_label("Checking USB devices…", "title-3"));
    gtk_box_append(GTK_BOX(page), GTK_WIDGET(app->usb_pending));
    app->usb_records = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_box_append(GTK_BOX(page), app->usb_records);
    app->usb_devices = usb_list(app->usb_records);
    gtk_box_append(GTK_BOX(app->usb_records), text_label("Block stops current access. Forget removes a saved approval. Blocking an input or network device can disconnect you. Unmount storage first.", "dim-label"));
    gtk_box_append(GTK_BOX(app->usb_records), text_label("Remembered devices", "title-3"));
    app->usb_saved_summary = GTK_LABEL(text_label("", "dim-label"));
    gtk_box_append(GTK_BOX(app->usb_records), GTK_WIDGET(app->usb_saved_summary));
    app->usb_saved = usb_list(app->usb_records);
    group = group_new(page, "Device decisions", NULL);
    GtkWidget *automatic = gtk_switch_new();
    gtk_switch_set_active(GTK_SWITCH(automatic), app->usb_automatic);
    g_signal_connect(automatic, "notify::active", G_CALLBACK(usb_automatic_changed), app);
    group_add(group, control_row("Ask when a new device is connected", "USB prompts work independently of general notifications. You can always review devices here.", automatic));
    g_ptr_array_add(app->operation_widgets, automatic);
    group = group_new(page, "Prepare another USB profile", "Review devices individually. Keep essential input available and safely unmount storage before restrictive changes.");
    app->usb_enroll_profile = GTK_DROP_DOWN(profile_selector(app));
    group_add(group, control_row("Destination profile", NULL, GTK_WIDGET(app->usb_enroll_profile)));
    group_add(group, control_row("Review connected devices", NULL, profile_button(app, "Enroll devices…", PROFILE_ENROLL, app->usb_enroll_profile, NULL)));
}

typedef struct {
    gchar *label;
    gchar *uuid;
    gchar *source;
    gchar *interface;
} LanOption;

typedef struct {
    App *app;
    JsonObject *rule;
    GtkWidget *revoke;
} AccessRule;

static void lan_option_free(gpointer data)
{
    LanOption *option = data;
    g_free(option->label); g_free(option->uuid); g_free(option->source); g_free(option->interface); g_free(option);
}

static void access_rule_free(gpointer data)
{
    AccessRule *rule = data;
    json_object_unref(rule->rule); g_free(rule);
}

static gboolean boolean_member(JsonObject *object, const char *name)
{
    JsonNode *node = object != NULL ? json_object_get_member(object, name) : NULL;
    return node != NULL && JSON_NODE_HOLDS_VALUE(node) && json_node_get_value_type(node) == G_TYPE_BOOLEAN && json_node_get_boolean(node);
}

static gboolean boolean_member_valid(JsonObject *object, const char *name)
{
    JsonNode *node = object != NULL ? json_object_get_member(object, name) : NULL;
    return node != NULL && JSON_NODE_HOLDS_VALUE(node) && json_node_get_value_type(node) == G_TYPE_BOOLEAN;
}

static gboolean access_current(App *app)
{
    return app->access_loaded && !app->access_profile_invalid && app->access_inspected_profile != NULL &&
        g_strcmp0(app->access_inspected_profile, selected_profile(app, app->access_profile)) == 0;
}

static void access_update_actions(App *app, gboolean enabled)
{
    if (app->access_submit == NULL) return;
    gboolean current = access_current(app);
    gtk_widget_set_sensitive(GTK_WIDGET(app->access_rules), enabled && current);
    gtk_widget_set_sensitive(GTK_WIDGET(app->access_saved), enabled && current);
    gboolean ready = current && app->access_ready;
    gtk_widget_set_visible(app->access_recovery, !ready);
    gtk_widget_set_sensitive(GTK_WIDGET(app->access_submit), enabled && ready);
    if (app->access_apply != NULL) {
        const char *profile = selected_profile(app, app->access_profile);
        g_autofree gchar *label = g_strdup_printf("Review and apply %s…", profile != NULL ? profile : "profile");
        gtk_button_set_label(app->access_apply, label);
        gtk_widget_set_sensitive(GTK_WIDGET(app->access_apply), enabled && current && app->access_can_apply);
        gtk_widget_set_sensitive(GTK_WIDGET(app->access_restore), enabled && current && app->access_can_restore);
        gtk_widget_set_sensitive(GTK_WIDGET(app->access_reconcile), enabled && current && app->access_can_reconcile);
        gtk_widget_set_visible(GTK_WIDGET(app->access_reconcile), current && app->access_can_reconcile);
        gtk_widget_set_visible(gtk_widget_get_parent(GTK_WIDGET(app->access_reconcile)), current && app->access_can_reconcile);
        gboolean transaction = current && app->access_transaction != NULL && *app->access_transaction != '\0';
        gtk_widget_set_visible(GTK_WIDGET(app->access_last_change), transaction);
        gtk_widget_set_visible(gtk_widget_get_parent(GTK_WIDGET(app->access_last_change)), transaction);
        gtk_widget_set_sensitive(GTK_WIDGET(app->access_last_change), enabled && transaction);
    }
}

static gboolean access_revokes_edit(App *app, const char *profile, const char *id)
{
    if (g_strcmp0(app->access_edit_id, id) || g_strcmp0(app->access_edit_profile, profile)) return FALSE;
    /* Withdrawing the live grant leaves a different saved version editable. */
    for (GtkWidget *row = gtk_widget_get_first_child(GTK_WIDGET(app->access_saved)); row; row = gtk_widget_get_next_sibling(row)) {
        AccessRule *saved = g_object_get_data(G_OBJECT(row), "access-rule");
        if (saved && g_str_equal(string_member(saved->rule, "id", ""), id)) return FALSE;
    }
    return TRUE;
}

static void access_clear_rules(App *app)
{
    clear_list(app->access_rules);
    clear_list(app->access_saved);
    gtk_widget_set_visible(app->access_pending, FALSE);
    gtk_label_set_text(app->access_stamp, "");
    app->access_observed_at = 0;
}

/* This is a time label for the evidence. The helper rechecks every change. */
static void access_refresh_stamp(App *app)
{
    if (app->access_observed_at == 0) return;
    gint64 age = g_get_real_time() / G_USEC_PER_SEC - app->access_observed_at;
    gboolean stale = !access_current(app) || age < 0 || age >= PRIVATE_INSPECTION_MAX_AGE / G_USEC_PER_SEC;
    g_autoptr(GDateTime) when = g_date_time_new_from_unix_local(app->access_observed_at);
    g_autofree gchar *stamp = g_date_time_format(when, stale ?
        "Stale · Last checked %d %b %H:%M:%S · Refresh to verify" : "Checked %d %b %H:%M:%S");
    gtk_label_set_text(app->access_stamp, stamp);
}

static void access_invalidate(App *app, const char *message)
{
    app->access_loaded = FALSE;
    app->access_ready = FALSE;
    app->access_can_apply = FALSE;
    app->access_can_restore = FALSE;
    app->access_can_reconcile = FALSE;
    g_clear_pointer(&app->access_inspected_profile, g_free);
    g_clear_pointer(&app->access_transaction, g_free);
    access_refresh_stamp(app);
    if (app->access_recovery_summary != NULL) gtk_label_set_text(app->access_recovery_summary, "Firewall state needs inspection");
    if (app->access_recovery_detail != NULL) gtk_label_set_text(app->access_recovery_detail, message);
    update_actions(app);
}

static void access_retain_failure(App *app)
{
    if (app->access_failure_log == NULL) return;
    GtkTextIter start, end;
    gtk_text_buffer_get_bounds(app->log, &start, &end);
    g_autofree gchar *text = gtk_text_buffer_get_text(app->log, &start, &end, FALSE);
    gtk_text_buffer_set_text(app->access_failure_log, text, -1);
    gtk_widget_set_visible(GTK_WIDGET(app->access_failure), TRUE);
    gtk_expander_set_expanded(app->access_failure, FALSE);
}

static void clear_list(GtkListBox *list)
{
    GtkWidget *child;
    while ((child = gtk_widget_get_first_child(GTK_WIDGET(list))) != NULL) gtk_list_box_remove(list, child);
}

static void select_page(App *app, const char *name)
{
    if (app->navigation != NULL) {
        for (GtkWidget *row = gtk_widget_get_first_child(GTK_WIDGET(app->navigation)); row != NULL; row = gtk_widget_get_next_sibling(row)) {
            if (g_strcmp0(g_object_get_data(G_OBJECT(row), "page-name"), name) == 0) {
                gtk_list_box_select_row(app->navigation, GTK_LIST_BOX_ROW(row));
                return;
            }
        }
    }
    gtk_stack_set_visible_child_name(app->pages, name);
}

/* A cache only avoids redundant page reads. Every mutation still uses the
 * helper's fresh locked assessment; this is never authority to change policy. */
static gboolean private_inspection_current(App *app, guint resource)
{
    gint64 checked = resource == ACCESS_INSPECTION ? app->access_checked_at : app->connections_checked_at;
    gboolean loaded = resource == ACCESS_INSPECTION ? access_current(app) : app->connections_loaded;
    gint64 age = g_get_monotonic_time() - checked;
    return checked > 0 && loaded && age >= 0 && age < PRIVATE_INSPECTION_MAX_AGE;
}

static gboolean refresh_private(gpointer data)
{
    App *app = data;
    app->private_refresh_idle = 0;
    if (app->shutting_down || app->smoke_test || !administrator_ready(app)) {
        app->private_refresh = 0;
        app->private_refresh_manual = 0;
        return G_SOURCE_REMOVE;
    }
    if (app->operation != NULL || app->preview != NULL || app->usb_prompt != NULL) return G_SOURCE_REMOVE;
    /* Recheck automatic requests at dispatch: a preceding operation may have
     * already supplied the result while this request was queued. */
    for (guint resource = ACCESS_INSPECTION; resource <= CONNECTIONS_INSPECTION; resource <<= 1)
        if (!(app->private_refresh_manual & resource) && private_inspection_current(app, resource))
            app->private_refresh &= ~resource;
    /* Dispatch one queued inspection, lowest set bit first. */
    guint resource = app->private_refresh & -app->private_refresh;
    if (resource == 0) return G_SOURCE_REMOVE;
    gboolean automatic = !(app->private_refresh_manual & resource);
    app->private_refresh &= ~resource;
    app->private_refresh_manual &= ~resource;
    if (resource == ACCESS_INSPECTION) {
        const char *profile = app->access_profile_initialized ? selected_profile(app, app->access_profile) : NULL;
        const char *args[] = {"access", "list", profile};
        start_action_full(app, "Refresh access permissions", NULL, TRUE, FALSE, profile != NULL ? 3 : 2, args, automatic);
    } else if (resource == CONNECTIONS_INSPECTION) {
        const char *args[] = {"connections", "list", app->privacy_cursor};
        start_action_full(app, "Refresh connections", NULL, TRUE, FALSE, *app->privacy_cursor ? 3 : 2, args, automatic);
    } else if (resource == ACTIVITY_INSPECTION) {
        const char *args[] = {"backups"};
        start_action_full(app, "Refresh activity", NULL, TRUE, FALSE, G_N_ELEMENTS(args), args, automatic);
    } else if (resource == USB_SAVED_INSPECTION) {
        const char *args[] = {"usb", "saved"};
        start_action_full(app, "Check remembered USB devices", NULL, TRUE, FALSE, G_N_ELEMENTS(args), args, automatic);
    } else {
        const char *args[] = {"diagnostics", "show", "containers"};
        start_action_full(app, "Review protection details", NULL, TRUE, FALSE, G_N_ELEMENTS(args), args, automatic);
    }
    return G_SOURCE_REMOVE;
}

static void queue_private_refresh(App *app, guint flags)
{
    app->private_refresh |= flags;
    app->private_refresh_manual |= flags;
    if (app->private_refresh_idle == 0) app->private_refresh_idle = g_idle_add(refresh_private, app);
}

static void ensure_private_refresh(App *app, guint flags)
{
    if (app->shutting_down || app->smoke_test || !administrator_ready(app)) return;
    for (guint resource = ACCESS_INSPECTION; resource <= CONNECTIONS_INSPECTION; resource <<= 1) {
        if (!(flags & resource) || private_inspection_current(app, resource)) continue;
        if (app->operation != NULL && app->operation->inspection == resource) continue;
        app->private_refresh |= resource;
    }
    if (app->private_refresh != 0 && app->private_refresh_idle == 0)
        app->private_refresh_idle = g_idle_add(refresh_private, app);
}

static void access_refresh_clicked(GtkButton *button, gpointer data)
{
    (void)button;
    App *app = data;
    queue_private_refresh(app, ACCESS_INSPECTION);
    ensure_private_refresh(app, CONNECTIONS_INSPECTION);
}

static void connections_refresh_clicked(GtkButton *button, gpointer data)
{
    (void)button;
    queue_private_refresh(data, CONNECTIONS_INSPECTION);
}

static void privacy_page_clicked(GtkButton *button, gpointer data)
{
    App *app = data;
    if (app->privacy_target || app->operation) return;
    const char *cursor = GTK_WIDGET(button) == app->privacy_next ? app->privacy_next_cursor : "";
    /* Only deliberate page turns release the previous selection. */
    app->connections_loaded = FALSE;
    gtk_drop_down_set_model(app->privacy_connection, NULL);
    g_strlcpy(app->privacy_cursor, cursor, sizeof(app->privacy_cursor));
    connections_refresh_clicked(NULL, app);
}

/* Digests identify groups, never individual ports or public interface names. */
static GtkWidget *affected_permissions(App *app)
{
    GtkWidget *first = NULL;
    guint found = 0;
    for (GtkWidget *row = gtk_widget_get_first_child(GTK_WIDGET(app->access_rules)); row; row = gtk_widget_get_next_sibling(row)) {
        AccessRule *rule = g_object_get_data(G_OBJECT(row), "access-rule");
        if (!rule) continue;
        g_autofree gchar *key = g_compute_checksum_for_string(G_CHECKSUM_SHA256, string_member(rule->rule, "id", ""), -1);
        if (!g_strv_contains((const char *const *)app->alert_targets, key)) continue;
        g_autofree gchar *label = g_strdup_printf("Network changed · %s", adw_preferences_row_get_title(ADW_PREFERENCES_ROW(row)));
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), label);
        if (!first) first = row;
        found++;
    }
    if (found < g_strv_length(app->alert_targets))
        toast(app, "Some affected permissions are no longer in the verified list. Check the current firewall.");
    g_clear_pointer(&app->alert_targets, g_strfreev);
    return first;
}

static gboolean privacy_select_uuid(App *app, const char *uuid)
{
    guint length = json_array_get_length(app->connection_data);
    for (guint i = 0; i < length; i++) {
        JsonObject *item = json_array_get_object_element(app->connection_data, i);
        if (g_strcmp0(uuid, string_member(item, "uuid", NULL)) != 0) continue;
        gtk_drop_down_set_selected(app->privacy_connection, i);
        return TRUE;
    }
    GListModel *names = gtk_drop_down_get_model(app->privacy_connection);
    if (g_list_model_get_n_items(names) == length)
        gtk_string_list_append(GTK_STRING_LIST(names), "Previous connection unavailable");
    gtk_drop_down_set_selected(app->privacy_connection, length);
    gtk_label_set_text(app->privacy_summary, "The affected connection disappeared. No other connection was selected.");
    return FALSE;
}

/* Follow the user's navigation once, after any queued inspection has populated
 * the page. A delayed reply must not take focus after they navigate away. */
static void focus_reviewed_row(App *app)
{
    if (gtk_stack_get_transition_running(app->pages)) return;
    const char *topic = app->review_focus;
    app->review_focus = NULL;
    const char *page = gtk_stack_get_visible_child_name(app->pages);
    GtkWidget *target = NULL;
    if (g_str_equal(topic, "usb") && g_strcmp0(page, "usb") == 0) {
        target = gtk_widget_get_visible(GTK_WIDGET(app->usb_action)) ? GTK_WIDGET(app->usb_action) :
                 gtk_widget_get_first_child(GTK_WIDGET(app->usb_devices));
        for (guint i = 0; i < app->usb_inventory_rows->len; i++) {
            UsbDevice *device = g_ptr_array_index(app->usb_inventory_rows, i);
            if (g_str_equal(device->state, "blocked") || g_str_equal(device->state, "rejected")) {
                target = GTK_WIDGET(gtk_list_box_get_row_at_index(app->usb_devices, (int)i));
                break;
            }
        }
    } else if (g_str_equal(topic, "firewall") && g_strcmp0(page, "office") == 0) {
        if (app->alert_targets) target = affected_permissions(app);
        else if (app->access_ready) target = gtk_widget_get_first_child(GTK_WIDGET(app->access_rules));
        else if (app->access_can_reconcile) target = GTK_WIDGET(app->access_reconcile);
        else if (gtk_widget_get_visible(GTK_WIDGET(app->access_last_change))) target = GTK_WIDGET(app->access_last_change);
        if (target == NULL) target = GTK_WIDGET(app->access_profile);
    } else if (g_str_equal(topic, "network") && g_strcmp0(page, "privacy") == 0) {
        /* Saved drift on an offline entry takes priority over runtime limits
         * on the active connection. Never move a draft to another UUID. */
        GtkWidget *row = gtk_widget_get_first_child(GTK_WIDGET(app->privacy_findings));
        target = GTK_WIDGET(app->privacy_connection);
        if (app->privacy_target) target = app->privacy_discard;
        else if (app->connections_loaded && *app->privacy_runtime && g_str_equal(app->privacy_cursor, app->privacy_runtime))
            privacy_select_uuid(app, app->privacy_runtime);
        else if (row && app->connections_loaded) {
            target = row;
            const char *uuid = g_object_get_data(G_OBJECT(row), "uuid");
            int key = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(row), "field")) - 1;
            if (uuid && *uuid && privacy_select_uuid(app, uuid) && key >= 0 &&
                (key != 2 || gtk_widget_get_visible(app->privacy_mac_row)))
                target = GTK_WIDGET(privacy_field(app, key));
        } else if (app->connections_loaded && app->connection_data) {
            /* Remember the active connection only as a fallback while looking
             * for saved changes. Request it by UUID if it was on an earlier page. */
            guint choice = GTK_INVALID_LIST_POSITION;
            for (guint i = 0; i < json_array_get_length(app->connection_data); i++) {
                JsonObject *connection = json_array_get_object_element(app->connection_data, i);
                if (!boolean_member(connection, "active")) continue;
                const char *state = string_member(object_member(connection, "runtime"), "state", "unknown");
                if (g_str_equal(state, "pending")) { choice = i; break; }
                if (choice == GTK_INVALID_LIST_POSITION && !g_str_equal(state, "verified")) choice = i;
            }
            JsonObject *active = choice == GTK_INVALID_LIST_POSITION ? NULL : json_array_get_object_element(app->connection_data, choice);
            const char *uuid = string_member(active, "uuid", "");
            if (!*app->privacy_runtime || g_str_equal(string_member(object_member(active, "runtime"), "state", ""), "pending"))
                g_strlcpy(app->privacy_runtime, uuid, sizeof(app->privacy_runtime));
            if (*app->privacy_next_cursor || !g_str_equal(app->privacy_runtime, uuid)) {
                const char *cursor = *app->privacy_next_cursor ? app->privacy_next_cursor : app->privacy_runtime;
                g_strlcpy(app->privacy_cursor, cursor, sizeof(app->privacy_cursor));
                app->review_focus = topic;
                connections_refresh_clicked(NULL, app);
                return;
            }
            if (active) gtk_drop_down_set_selected(app->privacy_connection, choice);
        }
    } else if (g_str_equal(topic, "monitor") && g_strcmp0(page, "monitoring") == 0) {
        for (guint i = 0; i < app->operation_widgets->len; i++) {
            GtkWidget *widget = g_ptr_array_index(app->operation_widgets, i);
            Binding *binding = g_object_get_data(G_OBJECT(widget), "binding");
            if (binding != NULL && binding->action == find_action("monitor-status")) { target = widget; break; }
        }
    } else if (g_str_equal(topic, "diagnostics") && g_strcmp0(page, "diagnostics") == 0) {
        target = gtk_widget_get_first_child(GTK_WIDGET(app->diagnostics_findings));
    }
    if (target == NULL) return;
    for (GtkWidget *widget = target; widget != NULL; widget = gtk_widget_get_parent(widget)) {
        if (ADW_IS_EXPANDER_ROW(widget)) adw_expander_row_set_expanded(ADW_EXPANDER_ROW(widget), TRUE);
        if (GTK_IS_EXPANDER(widget)) gtk_expander_set_expanded(GTK_EXPANDER(widget), TRUE);
    }
    if (!gtk_widget_grab_focus(target)) gtk_widget_child_focus(target, GTK_DIR_TAB_FORWARD);
}

static void review_status_clicked(GtkButton *button, gpointer data)
{
    App *app = data;
    const char *topic = g_object_get_data(G_OBJECT(button), "topic");
    if (topic == NULL || !administrator_ready(app) || app->operation != NULL || app->preview != NULL) return;
    if (g_str_equal(topic, "firewall")) {
        select_page(app, "office");
        guint index;
        if (app->firewall_profile != NULL && g_strcmp0(app->firewall_profile, selected_profile(app, app->access_profile)) != 0 &&
            g_ptr_array_find_with_equal_func(app->profile_ids, app->firewall_profile, g_str_equal, &index)) {
            if (app->access_edit_id != NULL) {
                toast(app, "Finish the current edit before reviewing the assigned firewall profile.");
                gtk_widget_grab_focus(GTK_WIDGET(app->access_profile));
                return;
            }
            gtk_drop_down_set_selected(app->access_profile, index);
        }
        app->review_focus = topic;
        access_refresh_clicked(NULL, app);
    } else if (g_str_equal(topic, "network")) {
        select_page(app, "privacy");
        if (!app->privacy_target) *app->privacy_cursor = 0;
        *app->privacy_runtime = 0;
        app->review_focus = topic;
        connections_refresh_clicked(NULL, app);
    } else if (g_str_equal(topic, "usb") || g_str_equal(topic, "monitor")) {
        select_page(app, g_str_equal(topic, "usb") ? "usb" : "monitoring");
        app->review_focus = topic;
        focus_reviewed_row(app);
    } else {
        inspect_diagnostics(app, topic, 0, NULL);
    }
}

static void inspect_diagnostics(App *app, const char *topic, guint offset, const char *target)
{
    if (!topic || !administrator_ready(app) || app->operation || app->preview) return;
    g_autofree gchar *number = g_strdup_printf("%u", offset);
    /* A row can own the digest. Retain it before clearing the old findings. */
    if (target && !octoshield_token_valid(target)) return;
    if (target != app->diagnostics_target)
        g_strlcpy(app->diagnostics_target, target ? target : "", sizeof app->diagnostics_target);
    const char *args[] = {"diagnostics", "show", topic, number, target ? app->diagnostics_target : NULL};
    select_page(app, "diagnostics");
    app->review_focus = "diagnostics";
    app->diagnostics_topic = topic;
    app->container_apply = NULL;
    g_clear_pointer(&app->container_plan, json_object_unref);
    gtk_label_set_text(app->diagnostics_title, "Checking current evidence…");
    gtk_label_set_text(app->diagnostics_summary, "");
    clear_list(app->diagnostics_findings);
    start_action_full(app, "Review protection details", NULL, TRUE, FALSE, *app->diagnostics_target ? 5 : offset ? 4 : 3, args, TRUE);
}

static void service_recheck_clicked(GtkButton *button, gpointer data)
{
    inspect_diagnostics(data, "services", 0, g_object_get_data(G_OBJECT(button), "service-token"));
}

static void diagnostics_more_clicked(GtkButton *button, gpointer data)
{
    App *app = data;
    guint offset = GPOINTER_TO_UINT(g_object_get_data(G_OBJECT(button), "offset"));
    inspect_diagnostics(app, app->diagnostics_topic, offset, NULL);
}

static GtkWidget *managed_button(App *app, const char *label, GCallback callback)
{
    GtkWidget *button = gtk_button_new_with_label(label);
    gtk_widget_set_valign(button, GTK_ALIGN_CENTER);
    g_signal_connect(button, "clicked", callback, app);
    g_ptr_array_add(app->operation_widgets, button);
    return button;
}

static void access_choices_changed(GObject *object, GParamSpec *property, gpointer data)
{
    (void)object; (void)property;
    App *app = data;
    gtk_widget_set_visible(app->access_custom, gtk_drop_down_get_selected(app->access_preset) == 2);
    guint scope = gtk_drop_down_get_selected(app->access_scope);
    gtk_widget_set_visible(app->access_network_row, scope == 0);
    gtk_widget_set_visible(app->access_address, scope == 1);
    gtk_widget_set_visible(gtk_widget_get_ancestor(GTK_WIDGET(app->access_disconnect), ADW_TYPE_ACTION_ROW),
        scope == 0 && gtk_drop_down_get_selected(app->access_duration) < 3);
}

static void access_set_duration(App *app, gint64 expires, gboolean stop_on_disconnect)
{
    GtkStringList *durations = GTK_STRING_LIST(gtk_drop_down_get_model(app->access_duration));
    if (g_list_model_get_n_items(G_LIST_MODEL(durations)) > 4) gtk_string_list_remove(durations, 4);
    if (expires > 0) {
        g_autoptr(GDateTime) deadline = g_date_time_new_from_unix_local(expires);
        g_autofree gchar *label = deadline != NULL ? g_date_time_format(deadline, "Keep expiry · %d %b %H:%M:%S") : g_strdup("Keep expiry");
        gtk_string_list_append(durations, label);
    }
    gtk_drop_down_set_selected(app->access_duration, !app->access_edit_id ? 1 : expires > 0 ? 4 : 3);
    gtk_check_button_set_active(app->access_disconnect, stop_on_disconnect);
}

static void access_cancel_edit(GtkButton *button, gpointer data)
{
    (void)button;
    App *app = data;
    g_clear_pointer(&app->access_edit_id, g_free);
    g_clear_pointer(&app->access_edit_profile, g_free);
    gtk_drop_down_set_selected(app->access_preset, 0);
    gtk_drop_down_set_selected(app->access_scope, 0);
    gtk_drop_down_set_selected(app->access_protocol, 0);
    access_set_duration(app, 0, TRUE);
    gtk_editable_set_text(app->access_ports, "");
    gtk_editable_set_text(app->access_source, "");
    gtk_editable_set_text(app->access_interface, "");
    gtk_label_set_text(app->access_editing, "");
    gtk_expander_set_label(app->access_form, "Allow service");
    gtk_expander_set_expanded(app->access_form, FALSE);
    gtk_widget_set_visible(GTK_WIDGET(app->access_editing), FALSE);
    gtk_button_set_label(app->access_submit, "Review and allow access");
}

static GStrv access_arguments(App *app, GError **error)
{
    if (!access_current(app) || !app->access_ready ||
        (app->access_edit_id != NULL && g_strcmp0(app->access_edit_profile, app->access_inspected_profile) != 0)) {
        g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
            "Inspect the firewall and complete the recovery shown above before changing permissions. Your draft is retained.");
        return NULL;
    }
    const char *profile = app->access_edit_id != NULL ? app->access_edit_profile : selected_profile(app, app->access_profile);
    guint preset = gtk_drop_down_get_selected(app->access_preset);
    const char *ports = preset == 0 ? "80,443" : preset == 1 ? "22" : gtk_editable_get_text(app->access_ports);
    const char *protocol = preset != 2 || gtk_drop_down_get_selected(app->access_protocol) == 0 ? "tcp" : "udp";
    const char *source = NULL;
    const char *interface = NULL;
    g_autofree gchar *selected_lan = NULL;
    guint scope = gtk_drop_down_get_selected(app->access_scope);
    if (scope == 0) {
        guint index = gtk_drop_down_get_selected(app->access_network);
        if (app->connections_loaded && app->lan_options != NULL && index < app->lan_options->len) {
            LanOption *network = g_ptr_array_index(app->lan_options, index);
            if (*network->interface && g_uuid_string_is_valid(network->uuid)) {
                source = network->source;
                selected_lan = g_strdup_printf("%s@%s", network->interface, network->uuid);
                interface = selected_lan;
            }
        }
    } else if (scope == 1) {
        source = gtk_editable_get_text(app->access_source);
        interface = gtk_editable_get_text(app->access_interface);
        if (strchr(interface, '@') || (g_str_equal(source, "any") && g_str_equal(interface, "any"))) {
            g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                "Enter an interface name. For unrestricted access, choose Any network explicitly.");
            return NULL;
        }
    } else if (scope == 2) {
        source = "any"; interface = "any";
    }
    static const char *const durations[] = {"30", "60", "240", "0", "keep"};
    guint duration = gtk_drop_down_get_selected(app->access_duration);
    if (profile == NULL || source == NULL || *source == '\0' || interface == NULL || *interface == '\0' ||
        *ports == '\0' || duration >= G_N_ELEMENTS(durations) || (duration == 4 && app->access_edit_id == NULL)) {
        g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
            "Select a detected local network, or enter a specific source and interface under Custom scope. Choose the service and duration before continuing.");
        return NULL;
    }
    GPtrArray *args = g_ptr_array_new();
    g_ptr_array_add(args, g_strdup("access"));
    g_ptr_array_add(args, g_strdup(app->access_edit_id != NULL ? "update" : "allow"));
    g_ptr_array_add(args, g_strdup(profile));
    if (app->access_edit_id != NULL) g_ptr_array_add(args, g_strdup(app->access_edit_id));
    g_ptr_array_add(args, g_strdup(ports)); g_ptr_array_add(args, g_strdup(protocol));
    g_ptr_array_add(args, g_strdup(source)); g_ptr_array_add(args, g_strdup(interface));
    gboolean disconnect = selected_lan && duration < 3 && gtk_check_button_get_active(app->access_disconnect);
    g_ptr_array_add(args, disconnect ? g_strconcat(durations[duration], "+disconnect", NULL) : g_strdup(durations[duration]));
    g_ptr_array_add(args, NULL);
    return (GStrv)g_ptr_array_free(args, FALSE);
}

static void access_allow_clicked(GtkButton *button, gpointer data)
{
    (void)button;
    App *app = data;
    g_autoptr(GError) error = NULL;
    g_auto(GStrv) args = access_arguments(app, &error);
    if (args == NULL) { show_error(app, "Choose the access scope", error->message); return; }
    start_action(app, app->access_edit_id != NULL ? "Update network access" : "Allow network access",
        "Check the profile, ports, source, interface and duration. Other networks can reuse a subnet and interface. Stop sharing before switching networks. Docker forwarding is separate.",
        TRUE, TRUE, g_strv_length(args), (const char *const *)args);
}

static void access_revoke_clicked(GtkButton *button, gpointer data)
{
    (void)button;
    AccessRule *binding = data;
    if (!access_current(binding->app) || !g_str_equal(string_member(binding->rule, "state", ""), "active") ||
        g_strcmp0(binding->app->access_inspected_profile, string_member(binding->rule, "profile", "")) != 0) return;
    const char *args[] = {"access", "revoke", string_member(binding->rule, "profile", ""), string_member(binding->rule, "id", "")};
    start_action(binding->app, "Stop sharing", "Remove only this permission and check closure for new connections. Other rules may still allow access and existing sessions can continue.", TRUE, TRUE, G_N_ELEMENTS(args), args);
}

static void access_edit_clicked(GtkButton *button, gpointer data)
{
    (void)button;
    AccessRule *binding = data;
    App *app = binding->app;
    g_free(app->access_edit_id); app->access_edit_id = g_strdup(string_member(binding->rule, "id", ""));
    g_free(app->access_edit_profile); app->access_edit_profile = g_strdup(string_member(binding->rule, "profile", ""));
    gtk_drop_down_set_selected(app->access_preset, 2);
    gboolean unrestricted = g_str_equal(string_member(binding->rule, "source", ""), "any") &&
        g_str_equal(string_member(binding->rule, "interface", ""), "any");
    gtk_drop_down_set_selected(app->access_scope, unrestricted ? 2 : 1);
    gtk_editable_set_text(app->access_ports, string_member(binding->rule, "ports", ""));
    gtk_editable_set_text(app->access_source, string_member(binding->rule, "source", ""));
    gtk_editable_set_text(app->access_interface, string_member(binding->rule, "interface", ""));
    gtk_drop_down_set_selected(app->access_protocol, g_str_equal(string_member(binding->rule, "protocol", "tcp"), "udp") ? 1 : 0);
    gboolean disconnect = boolean_member(binding->rule, "stop_on_disconnect");
    access_set_duration(app, json_object_get_int_member(binding->rule, "expires_at"), disconnect);
    gtk_expander_set_label(app->access_form, "Edit permission");
    gtk_expander_set_expanded(app->access_form, TRUE);
    gtk_widget_set_visible(GTK_WIDGET(app->access_editing), TRUE);
    g_autofree gchar *label = octoshield_text_sanitize(string_member(binding->rule, "label", "incoming access"), -1);
    g_autofree gchar *editing = g_strdup_printf("Editing %s in %s. %s", label, app->access_edit_profile, disconnect ?
        "Keep expiry retains disconnect cleanup. For a new timer with cleanup, select a local network again." :
        "Choose a new duration only to change the expiry.");
    gtk_label_set_text(app->access_editing, editing);
    gtk_button_set_label(app->access_submit, "Review and update access");
    gtk_widget_grab_focus(GTK_WIDGET(app->access_ports));
}

static void access_recovery_clicked(GtkButton *button, gpointer data)
{
    App *app = data;
    if (!access_current(app)) return;
    const char *command = g_object_get_data(G_OBJECT(button), "access-recovery");
    const char *profile = selected_profile(app, app->access_profile);
    if (g_strcmp0(command, "restore") == 0 && app->access_can_restore) {
        const char *args[] = {"access", "restore"};
        start_action(app, "Restore original firewall", "If the original firewall was off, restoring it disables UFW. Review the original settings first. Your permission draft is retained.", TRUE, TRUE, G_N_ELEMENTS(args), args);
    } else if (g_strcmp0(command, "recover") == 0 && app->access_can_apply) {
        const char *args[] = {"access", "recover", profile};
        start_action(app, "Apply selected firewall profile", "Review the selected profile's exact firewall changes. Applying the profile does not submit the permission draft below.", TRUE, TRUE, G_N_ELEMENTS(args), args);
    } else if (g_strcmp0(command, "reconcile") == 0 && app->access_can_reconcile) {
        const char *args[] = {"access", "reconcile", profile};
        start_action(app, "Review external firewall changes", "Compare external firewall changes with OctoShield's record. Accepting updates tracking only, retains the original recovery baseline, and leaves Apply or Restore as a separate decision.", TRUE, TRUE, G_N_ELEMENTS(args), args);
    } else if (g_strcmp0(command, "last-change") == 0 && app->access_transaction != NULL && *app->access_transaction != '\0') {
        const char *args[] = {"backup-show", app->access_transaction};
        start_action(app, "View last firewall change", NULL, TRUE, FALSE, G_N_ELEMENTS(args), args);
    }
}

static gboolean access_result_valid(JsonObject *root)
{
    JsonObject *recovery = object_member(root, "recovery");
    JsonObject *observed = object_member(recovery, "observed");
    const char *profile = string_member(root, "profile", "");
    const char *assigned = string_member(root, "assigned_profile", "");
    const char *reason = string_member(recovery, "reason", "");
    const char *result = string_member(recovery, "last_result", NULL);
    const char *message = string_member(recovery, "message", NULL);
    const char *transaction = string_member(recovery, "transaction", NULL);
    const char *state = string_member(observed, "state", "");
    const char *summary = string_member(observed, "summary", NULL);
    const char *guidance = string_member(root, "summary", NULL);
    JsonNode *checked = json_object_get_member(root, "checked_at");
    if (checked == NULL || !JSON_NODE_HOLDS_VALUE(checked) || json_node_get_value_type(checked) != G_TYPE_INT64 ||
        json_node_get_int(checked) <= 0 || json_node_get_int(checked) > g_get_real_time() / G_USEC_PER_SEC ||
        !g_regex_match_simple("^[a-z][a-z0-9-]{0,31}$", profile, 0, 0) || g_str_equal(profile, "unmanaged") ||
        !g_regex_match_simple("^[a-z][a-z0-9-]{0,31}$", assigned, 0, 0) ||
        !boolean_member_valid(root, "ready") || !boolean_member_valid(root, "managed") ||
        !boolean_member_valid(recovery, "can_apply") || !boolean_member_valid(recovery, "can_restore") || !boolean_member_valid(recovery, "can_reconcile") ||
        !g_regex_match_simple("^(ready|unmanaged|different-profile|incomplete|pending|drift|unavailable)$", reason, 0, 0) ||
        !g_regex_match_simple("^(active|inactive|partial|unknown|unsupported)$", state, 0, 0) ||
        result == NULL || strlen(result) > 64 || message == NULL || strlen(message) > 4096 ||
        summary == NULL || strlen(summary) > 4096 || guidance == NULL || strlen(guidance) > 4096 ||
        transaction == NULL || strlen(transaction) > 40 ||
        (*transaction != '\0' && !g_regex_match_simple("^[0-9]{8}T[0-9]{6}Z-[1-9][0-9]*$", transaction, 0, 0))) return FALSE;
    if (boolean_member(root, "ready") &&
        !((g_str_equal(reason, "ready") && g_str_equal(assigned, profile) && g_str_equal(state, "active") && boolean_member(root, "managed")) ||
          (g_str_equal(reason, "unmanaged") && g_str_equal(assigned, "unmanaged") && !boolean_member(root, "managed")))) return FALSE;
    if (boolean_member(root, "ready") && boolean_member(recovery, "can_reconcile")) return FALSE;
    JsonArray *rules = array_member(root, "rules");
    /* At most 256 applied and 256 independently saved rules. */
    if (rules == NULL || json_array_get_length(rules) > 512) return FALSE;
    for (guint i = 0; i < json_array_get_length(rules); i++) {
        JsonNode *node = json_array_get_element(rules, i);
        if (!JSON_NODE_HOLDS_OBJECT(node)) return FALSE;
        JsonObject *rule = json_node_get_object(node);
        const char *id = string_member(rule, "id", "");
        JsonNode *expiry = json_object_get_member(rule, "expires_at");
        if (!g_regex_match_simple("^[gr][0-9]{1,16}-[0-9]{1,10}-[0-9]{1,5}$", id, 0, 0) ||
            expiry == NULL || !JSON_NODE_HOLDS_VALUE(expiry) || json_node_get_value_type(expiry) != G_TYPE_INT64 ||
            json_node_get_int(expiry) < 0 || json_node_get_int(expiry) > G_GINT64_CONSTANT(9007199254740991)) return FALSE;
        if (strchr(string_member(rule, "interface", ""), '@')) return FALSE;
        if (json_object_has_member(rule, "stop_on_disconnect") &&
            (!boolean_member_valid(rule, "stop_on_disconnect") ||
             (boolean_member(rule, "stop_on_disconnect") && json_node_get_int(expiry) == 0))) return FALSE;
        if (g_str_equal(string_member(rule, "state", ""), "active") &&
            (!g_str_equal(profile, assigned) || !boolean_member(root, "managed") ||
             (json_node_get_int(expiry) > 0 && json_node_get_int(expiry) <= json_node_get_int(checked)))) return FALSE;
        const char *args[] = {"access", "allow", profile, string_member(rule, "ports", ""), string_member(rule, "protocol", ""),
            string_member(rule, "source", ""), string_member(rule, "interface", ""), "0"};
        g_auto(GStrv) checked = octoshield_action_argv(TRUE, G_N_ELEMENTS(args), args, NULL);
        if (checked == NULL) return FALSE;
    }
    return TRUE;
}

static gboolean show_access(App *app, JsonObject *root)
{
    JsonArray *rules = array_member(root, "rules");
    if (app->access_rules == NULL) return FALSE;
    if (!access_result_valid(root)) {
        access_invalidate(app, "The firewall inspection result is incomplete or invalid. Inspect again before making changes; your permission draft is retained.");
        access_clear_rules(app);
        gtk_label_set_text(app->access_summary, "No current permissions have been verified.");
        return FALSE;
    }
    const char *profile = string_member(root, "profile", "unmanaged");
    guint profile_index = GTK_INVALID_LIST_POSITION;
    for (guint i = 0; i < app->profile_ids->len; i++)
        if (g_str_equal(g_ptr_array_index(app->profile_ids, i), profile)) profile_index = i;
    if (profile_index == GTK_INVALID_LIST_POSITION) {
        app->access_profile_invalid = TRUE;
        access_clear_rules(app);
        access_invalidate(app, "The inspected profile is missing from the current profile list. Refresh system status and inspect again; your draft is retained.");
        gtk_label_set_text(app->access_summary, "The inspected firewall profile is missing from the current profile list. Refresh system status and permissions before continuing.");
        return FALSE;
    }
    if (app->access_profile_initialized && !app->access_profile_invalid &&
        g_strcmp0(profile, selected_profile(app, app->access_profile)) != 0) {
        access_invalidate(app, "The inspection belongs to a different selected profile. Inspect your selected profile before making changes.");
        access_clear_rules(app);
        return FALSE;
    }
    app->access_syncing = TRUE;
    gtk_drop_down_set_selected(app->access_profile, profile_index);
    app->access_syncing = FALSE;
    app->access_profile_initialized = TRUE;
    app->access_profile_invalid = FALSE;
    g_free(app->access_inspected_profile); app->access_inspected_profile = g_strdup(profile);
    JsonObject *recovery = object_member(root, "recovery");
    JsonObject *observed = object_member(recovery, "observed");
    app->access_ready = boolean_member(root, "ready");
    app->access_can_apply = boolean_member(recovery, "can_apply");
    app->access_can_restore = boolean_member(recovery, "can_restore");
    app->access_can_reconcile = boolean_member(recovery, "can_reconcile");
    g_free(app->access_transaction); app->access_transaction = g_strdup(string_member(recovery, "transaction", ""));
    g_autofree gchar *heading = g_strdup_printf("%s · Selected profile: %s", app->access_ready ? "Ready for permissions" : "Firewall needs review", profile);
    gtk_label_set_text(app->access_recovery_summary, heading);
    g_autofree gchar *detail = g_strdup_printf("Recorded assignment: %s · Last result: %s\n%s\nLast change: %s\nCurrent observation (%s): %s",
        string_member(root, "assigned_profile", "unknown"), string_member(recovery, "last_result", "unknown"),
        string_member(root, "summary", ""), string_member(recovery, "message", ""),
        string_member(observed, "state", "unknown"), string_member(observed, "summary", ""));
    g_autofree gchar *safe_detail = octoshield_text_sanitize(detail, -1);
    gtk_label_set_text(app->access_recovery_detail, safe_detail);
    g_autofree gchar *summary = octoshield_text_sanitize(string_member(root, "summary", "Review the permissions and their observed state below."), -1);
    gtk_label_set_text(app->access_summary, summary);
    access_clear_rules(app);
    app->access_observed_at = json_object_get_int_member(root, "checked_at");
    for (guint i = 0; i < json_array_get_length(rules); i++) {
        JsonNode *node = json_array_get_element(rules, i);
        if (!JSON_NODE_HOLDS_OBJECT(node)) continue;
        JsonObject *rule = json_node_get_object(node);
        const char *id = string_member(rule, "id", "");
        if (!g_regex_match_simple("^[a-zA-Z0-9-]{1,96}$", id, 0, 0)) continue;
        GtkWidget *row = adw_action_row_new();
        adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row), FALSE);
        g_autofree gchar *label = octoshield_text_sanitize(string_member(rule, "label", "Incoming access"), -1);
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), label);
        const char *state = string_member(rule, "state", "unknown");
        gboolean active = g_str_equal(state, "active");
        const char *state_label = active ? "Active" : g_str_equal(state, "pending") ? "Saved, not active" : g_str_equal(state, "expired") ? "Expired" : g_str_equal(state, "failed") ? "Apply failed" : "Not verified";
        gint64 expires = json_object_get_int_member(rule, "expires_at");
        g_autoptr(GDateTime) when = expires > 0 ? g_date_time_new_from_unix_local(expires) : NULL;
        g_autofree gchar *expiry = when != NULL ? g_date_time_format(when, "Expiry %d %b %Y %H:%M:%S") :
            g_strdup(expires == 0 ? "Until revoked" : "Expiry unavailable");
        g_autofree gchar *raw = g_strdup_printf("%s · %s/%s · From %s on %s\nProfile %s · %s%s", state_label,
            string_member(rule, "ports", "?"), string_member(rule, "protocol", "?"),
            string_member(rule, "source", "?"), string_member(rule, "interface", "?"), profile, expiry,
            boolean_member(rule, "stop_on_disconnect") ? " · Stop on disconnect" : "");
        g_autofree gchar *subtitle = octoshield_text_sanitize(raw, -1);
        adw_action_row_set_subtitle(ADW_ACTION_ROW(row), subtitle);
        AccessRule *binding = g_new0(AccessRule, 1);
        binding->app = app; binding->rule = json_object_ref(rule);
        json_object_set_string_member(binding->rule, "profile", profile);
        g_object_set_data_full(G_OBJECT(row), "access-rule", binding, access_rule_free);
        GtkWidget *edit = gtk_button_new_with_label("Edit");
        GtkWidget *revoke = gtk_button_new_with_label("Stop sharing");
        gtk_widget_set_visible(revoke, active);
        gtk_widget_set_sensitive(revoke, active);
        binding->revoke = revoke;
        gtk_widget_set_valign(edit, GTK_ALIGN_CENTER); gtk_widget_set_valign(revoke, GTK_ALIGN_CENTER);
        g_signal_connect(edit, "clicked", G_CALLBACK(access_edit_clicked), binding);
        g_signal_connect(revoke, "clicked", G_CALLBACK(access_revoke_clicked), binding);
        adw_action_row_add_suffix(ADW_ACTION_ROW(row), edit); adw_action_row_add_suffix(ADW_ACTION_ROW(row), revoke);
        gtk_list_box_append(active ? app->access_rules : app->access_saved, row);
    }
    if (gtk_widget_get_first_child(GTK_WIDGET(app->access_rules)) == NULL) {
        GtkWidget *empty = adw_action_row_new();
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(empty), "No verified active permissions for this profile.");
        gtk_list_box_append(app->access_rules, empty);
    }
    gtk_widget_set_visible(app->access_pending, gtk_widget_get_first_child(GTK_WIDGET(app->access_saved)) != NULL);
    app->access_loaded = TRUE;
    access_refresh_stamp(app);
    update_actions(app);
    return TRUE;
}

static JsonObject *selected_connection(App *app)
{
    guint index = gtk_drop_down_get_selected(app->privacy_connection);
    return app->connection_data != NULL && index < json_array_get_length(app->connection_data) ? json_array_get_object_element(app->connection_data, index) : NULL;
}

static const char *const privacy_keys[] = {"autoconnect", "discovery", "mac"};
static const char *const privacy_names[] = {"Automatic connection", "Local discovery", "Wi-Fi MAC address"};

static GtkDropDown *privacy_field(App *app, guint i)
{
    return i == 0 ? app->privacy_autoconnect : i == 1 ? app->privacy_discovery : app->privacy_mac;
}

static guint privacy_value(JsonObject *item, guint i)
{
    if (i == 0) {
        const char *value = string_member(item, "autoconnect", "");
        return g_str_equal(value, "yes") ? 0 : g_str_equal(value, "no") ? 1 : 2;
    }
    if (i == 1) {
        const char *a = string_member(item, "mdns", "");
        const char *b = string_member(item, "llmnr", "");
        if (g_strcmp0(a, b) != 0) return 2;
        return g_str_equal(a, "2") ? 0 : g_str_equal(a, "0") ? 1 : 2;
    }
    const char *mac = string_member(item, "mac", "");
    return g_str_equal(mac, "stable") ? 0 : g_str_equal(mac, "permanent") ? 1 : 2;
}

static const char *privacy_description(JsonObject *item, guint i)
{
    guint index = privacy_value(item, i);
    if (index == 2) return i == 1 ? "Mixed or unknown" : "Unknown";
    if (i == 2) return index == 0 ? "Stable" : "Permanent";
    return index == 0 ? "On" : "Off";
}

static void privacy_clear_draft(App *app)
{
    g_clear_pointer(&app->privacy_target, g_free);
    g_clear_pointer(&app->privacy_token, g_free);
}

static void privacy_actions(App *app, gboolean enabled)
{
    if (!app->privacy_save) return;
    JsonObject *item = selected_connection(app);
    const char *token = string_member(item, "token", NULL);
    gboolean ready = enabled && app->connections_loaded && token != NULL;
    gboolean editing = app->privacy_target != NULL;
    gtk_widget_set_sensitive(GTK_WIDGET(app->privacy_connection), enabled && !editing);
    gtk_widget_set_sensitive(app->privacy_first, enabled && !editing);
    gtk_widget_set_sensitive(app->privacy_next, enabled && !editing && app->connections_loaded);
    gtk_widget_set_sensitive(app->privacy_save, ready && editing && g_strcmp0(token, app->privacy_token) == 0 &&
        g_strcmp0(app->privacy_target, string_member(item, "uuid", NULL)) == 0);
    gtk_widget_set_visible(app->privacy_discard, editing);
    gtk_widget_set_sensitive(app->privacy_discard, enabled);
    gtk_widget_set_sensitive(app->privacy_connect, ready && !editing);
    gtk_widget_set_sensitive(GTK_WIDGET(app->privacy_findings), enabled && app->connections_loaded && !editing);
    for (guint i = 0; i < 3; i++)
        gtk_widget_set_sensitive(GTK_WIDGET(privacy_field(app, i)), ready);
}

static void privacy_changed(App *app)
{
    if (app->privacy_syncing) return;
    JsonObject *item = selected_connection(app);
    if (!item) return;
    gboolean dirty = FALSE;
    for (guint i = 0; i < 3; i++) {
        guint choice = gtk_drop_down_get_selected(privacy_field(app, i));
        if (choice < 2 && choice != privacy_value(item, i)) dirty = TRUE;
    }
    if (!dirty) privacy_clear_draft(app);
    else if (!app->privacy_target) {
        app->privacy_target = g_strdup(string_member(item, "uuid", NULL));
        app->privacy_token = g_strdup(string_member(item, "token", NULL));
    }
    privacy_actions(app, administrator_ready(app) && app->operation == NULL);
}

static void privacy_selected(GObject *object, GParamSpec *property, gpointer data)
{
    (void)object; (void)property;
    App *app = data;
    if (app->privacy_syncing) return;
    JsonObject *item = selected_connection(app);
    gboolean editing = app->privacy_target != NULL;
    gboolean stale = editing && (!item || g_strcmp0(app->privacy_target, string_member(item, "uuid", NULL)) != 0 ||
        g_strcmp0(app->privacy_token, string_member(item, "token", NULL)) != 0);
    const char *type = string_member(item, "type", "");
    gboolean wifi = g_str_equal(type, "wifi") || g_str_equal(type, "802-11-wireless");
    gtk_widget_set_visible(app->privacy_mac_row, wifi);
    JsonObject *runtime = object_member(item, "runtime");
    gboolean active = boolean_member(item, "active");
    gboolean known = boolean_member(item, "active_known") || (!boolean_member_valid(item, "active_known") && boolean_member_valid(item, "active"));
    gtk_widget_set_visible(app->privacy_connect, known && (!active || boolean_member(runtime, "reconnect")));
    gtk_button_set_label(GTK_BUTTON(app->privacy_connect), active ? "Reconnect…" : "Connect…");
    app->privacy_syncing = TRUE;
    for (guint i = 0; i < 3; i++) {
        if (!editing) gtk_drop_down_set_selected(privacy_field(app, i), privacy_value(item, i));
        g_autofree gchar *line = g_strdup_printf("Expected %s · Saved %s", privacy_description(object_member(item, "expected"), i), privacy_description(item, i));
        g_autofree gchar *details = active && i > 0 ?
            g_strdup_printf("%s · Active %s", line, privacy_description(runtime, i)) : g_strdup(line);
        adw_action_row_set_subtitle(app->privacy_rows[i], item ? details : NULL);
    }
    app->privacy_syncing = FALSE;
    const char *summary = stale ? "This connection changed or disappeared. Your draft was kept. Discard it and review the current settings before saving." :
        !item ? "Choose a saved connection. A missing entry is never replaced by a different one." :
        string_member(runtime, "summary", "Active connection privacy has not been verified.");
    g_autofree gchar *message = g_strdup_printf("%s%s", summary,
        *app->privacy_next_cursor ? "\nMore saved connections are available." :
        app->connections_incomplete ? "\nSome connections could not be inspected. Refresh to retry." : "");
    g_autofree gchar *safe_message = octoshield_text_sanitize(message, -1);
    gtk_label_set_text(app->privacy_summary, safe_message);
    privacy_actions(app, administrator_ready(app) && app->operation == NULL);
    GString *sources = g_string_new("Configuration sources");
    JsonArray *files = array_member(item, "source_files");
    for (guint i = 0; files != NULL && i < MIN(json_array_get_length(files), 16U); i++) {
        JsonNode *node = json_array_get_element(files, i);
        if (JSON_NODE_HOLDS_VALUE(node) && json_node_get_value_type(node) == G_TYPE_STRING) g_string_append_printf(sources, "\n%s", json_node_get_string(node));
    }
    if (files == NULL || json_array_get_length(files) == 0) g_string_append(sources, "\nNo persistent connection file was identified.");
    g_autofree gchar *safe = octoshield_text_sanitize(sources->str, -1);
    gtk_label_set_text(app->privacy_source, safe); g_string_free(sources, TRUE);
}

static gboolean show_connections(App *app, JsonObject *root)
{
    JsonArray *connections = array_member(root, "connections");
    if (connections == NULL || json_array_get_length(connections) > 256 || app->privacy_connection == NULL) return FALSE;
    const char *next = string_member(root, "next_cursor", "");
    if (g_strcmp0(string_member(root, "cursor", ""), app->privacy_cursor) != 0 ||
        (*next && (!g_uuid_string_is_valid(next) || strcmp(next, app->privacy_cursor) <= 0))) return FALSE;
    g_strlcpy(app->privacy_next_cursor, next, sizeof(app->privacy_next_cursor));
    gtk_widget_set_visible(app->privacy_first, *app->privacy_cursor != 0);
    gtk_widget_set_visible(app->privacy_next, *next != 0);
    app->connections_incomplete = boolean_member(root, "incomplete");
    g_autofree gchar *selected = g_strdup(app->privacy_target ? app->privacy_target : string_member(selected_connection(app), "uuid", ""));
    gboolean missing = !*selected && gtk_drop_down_get_selected(app->privacy_connection) != GTK_INVALID_LIST_POSITION;
    app->privacy_syncing = TRUE;
    guint old_network_index = gtk_drop_down_get_selected(app->access_network);
    LanOption *old_network = app->lan_options != NULL && old_network_index < app->lan_options->len ? g_ptr_array_index(app->lan_options, old_network_index) : NULL;
    if (old_network != NULL) {
        g_free(app->access_network_identity);
        app->access_network_identity = g_strdup_printf("%s|%s|%s", old_network->uuid, old_network->source, old_network->interface);
    }
    g_clear_pointer(&app->connection_data, json_array_unref);
    app->connection_data = json_array_new();
    g_clear_pointer(&app->lan_options, g_ptr_array_unref);
    app->lan_options = g_ptr_array_new_with_free_func(lan_option_free);
    GtkStringList *names = gtk_string_list_new(NULL);
    GtkStringList *networks = gtk_string_list_new(NULL);
    guint selected_index = GTK_INVALID_LIST_POSITION;
    guint network_index = GTK_INVALID_LIST_POSITION;
    for (guint i = 0; i < json_array_get_length(connections); i++) {
        JsonNode *node = json_array_get_element(connections, i);
        if (!JSON_NODE_HOLDS_OBJECT(node)) continue;
        JsonObject *connection = json_node_get_object(node);
        const char *uuid = string_member(connection, "uuid", "");
        if (!g_uuid_string_is_valid(uuid)) continue;
        gboolean active = boolean_member(connection, "active");
        g_autofree gchar *raw = g_strdup_printf("%.100s%s", string_member(connection, "name", "Saved connection"), active ? " · connected" : "");
        g_autofree gchar *name = octoshield_text_sanitize(raw, -1);
        gtk_string_list_append(names, name);
        guint index = json_array_get_length(app->connection_data);
        if (selected_index == GTK_INVALID_LIST_POSITION && active) selected_index = index;
        json_array_add_object_element(app->connection_data, json_object_ref(connection));
        if (!active || !boolean_member(connection, "lan_candidate")) continue;
        JsonArray *subnets = array_member(connection, "subnets");
        for (guint j = 0; subnets != NULL && j < MIN(json_array_get_length(subnets), 16U); j++) {
            JsonNode *subnet = json_array_get_element(subnets, j);
            if (!JSON_NODE_HOLDS_VALUE(subnet) || json_node_get_value_type(subnet) != G_TYPE_STRING) continue;
            LanOption *option = g_new0(LanOption, 1);
            option->uuid = g_strdup(uuid);
            option->source = g_strdup(json_node_get_string(subnet));
            option->interface = g_strdup(string_member(connection, "interface", ""));
            option->label = g_strdup_printf("%s · %s · %s", option->source, option->interface, name);
            g_autofree gchar *identity = g_strdup_printf("%s|%s|%s", option->uuid, option->source, option->interface);
            if (g_strcmp0(app->access_network_identity, identity) == 0) network_index = app->lan_options->len;
            gtk_string_list_append(networks, option->label); g_ptr_array_add(app->lan_options, option);
        }
    }
    gtk_drop_down_set_model(app->privacy_connection, G_LIST_MODEL(names));
    if (*selected || missing) privacy_select_uuid(app, selected);
    else if (selected_index != GTK_INVALID_LIST_POSITION) gtk_drop_down_set_selected(app->privacy_connection, selected_index);
    /* GTK versions differ in whether a nonempty dropdown can be unselected.
     * A real placeholder keeps ambiguous scopes outside the valid indices. */
    if (network_index == GTK_INVALID_LIST_POSITION && app->access_network_identity == NULL && app->lan_options->len == 1) network_index = 0;
    if (network_index == GTK_INVALID_LIST_POSITION) {
        gtk_string_list_append(networks, app->lan_options->len == 0 ? "No local network detected" : app->access_network_identity != NULL ? "Previous network unavailable · choose a network…" : "Choose a local network…");
        network_index = app->lan_options->len;
    }
    gtk_drop_down_set_model(app->access_network, G_LIST_MODEL(networks));
    gtk_drop_down_set_selected(app->access_network, network_index);
    adw_action_row_set_subtitle(ADW_ACTION_ROW(app->access_network_row), app->lan_options->len == 0 ? "No active physical Wi-Fi or Ethernet subnet was detected. Connect to your local network and refresh, or enter a custom scope." :
        app->lan_options->len == 1 ? "Applies to this subnet and incoming interface. Another connection can reuse both." : "Several subnets are connected. Choose which subnet's devices may connect; the permission does not include the others.");
    g_object_unref(names); g_object_unref(networks);
    app->connections_loaded = TRUE;
    app->privacy_syncing = FALSE;
    privacy_findings(app, root);
    privacy_selected(NULL, NULL, app);
    if (!app->privacy_target && json_array_get_length(app->connection_data) == 0)
        gtk_label_set_text(app->privacy_summary, "No supported saved connections were found. Refresh to retry.");
    return TRUE;
}

static void privacy_discard_clicked(GtkButton *button, gpointer data)
{
    (void)button;
    privacy_clear_draft(data);
    privacy_selected(NULL, NULL, data);
}

static GStrv privacy_request(App *app, JsonObject *item, int single, const char *decision)
{
    const char *token = string_member(item, "token", NULL);
    const char *uuid = string_member(item, "uuid", NULL);
    if (!app->connections_loaded || !uuid || !token) return NULL;
    if (single < 0 && (g_strcmp0(app->privacy_target, uuid) != 0 || g_strcmp0(app->privacy_token, token) != 0)) return NULL;
    const char *args[] = {"connections", "save", uuid, token, "keep", "keep", "keep", NULL};
    for (int i = 0; i < 3; i++) {
        if (single >= 0) {
            if (single == i) args[4 + i] = decision;
            continue;
        }
        guint n = gtk_drop_down_get_selected(privacy_field(app, i));
        if (n >= 2 || n == privacy_value(item, i)) continue;
        args[4 + i] = i == 2 ? (n == 0 ? "stable" : "permanent") : (n == 0 ? "true" : "false");
    }
    if (g_str_equal(args[4], "keep") && g_str_equal(args[5], "keep") && g_str_equal(args[6], "keep")) return NULL;
    return g_strdupv((GStrv)args);
}

static void privacy_save_clicked(GtkButton *button, gpointer data)
{
    App *app = data;
    const char *uuid = g_object_get_data(G_OBJECT(button), "target-uuid");
    int field = -1;
    if (uuid != NULL) {
        if (app->privacy_target) return;
        if (!app->connections_loaded || !privacy_select_uuid(app, uuid)) return;
        field = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(button), "field"));
    }
    g_auto(GStrv) args = privacy_request(app, selected_connection(app), field, g_object_get_data(G_OBJECT(button), "decision"));
    if (args == NULL) {
        show_error(app, "Choose a connection and setting", "Refresh, choose a saved connection and review its current settings.");
        return;
    }
    start_action(app, "Review connection changes", NULL, TRUE, TRUE, 7, (const char *const *)args);
}

static GtkWidget *privacy_resolution(App *app, const char *uuid, int field, const char *decision, const char *label)
{
    GtkWidget *button = gtk_button_new_with_label(label);
    g_object_set_data_full(G_OBJECT(button), "target-uuid", g_strdup(uuid), g_free);
    g_object_set_data(G_OBJECT(button), "field", GINT_TO_POINTER(field));
    g_object_set_data(G_OBJECT(button), "decision", (gpointer)decision);
    g_signal_connect(button, "clicked", G_CALLBACK(privacy_save_clicked), app);
    return button;
}

static void privacy_findings(App *app, JsonObject *root)
{
    clear_list(app->privacy_findings);
    JsonArray *findings = array_member(root, "findings");
    const char *id = string_member(root, "profile", "unmanaged");
    g_autofree gchar *profile = g_strdup(id);
    if (*profile) profile[0] = g_ascii_toupper(profile[0]);
    for (guint i = 0; findings && i < MIN(256U, json_array_get_length(findings)); i++) {
        JsonNode *node = json_array_get_element(findings, i);
        if (!JSON_NODE_HOLDS_OBJECT(node)) continue;
        JsonObject *finding = json_node_get_object(node);
        const char *uuid = string_member(finding, "uuid", "");
        const char *field = string_member(finding, "field", "");
        const char *expected = string_member(finding, "expected", "Unknown");
        const char *saved = string_member(finding, "saved", "Unknown");
        JsonObject *item = NULL;
        for (guint j = 0; j < json_array_get_length(app->connection_data); j++) {
            JsonObject *candidate = json_array_get_object_element(app->connection_data, j);
            if (g_strcmp0(uuid, string_member(candidate, "uuid", NULL)) == 0) { item = candidate; break; }
        }
        const char *name = string_member(item, "name", *uuid ? uuid : "Shared NetworkManager configuration");
        int key = -1;
        for (int j = 0; j < 3; j++) if (g_str_equal(field, privacy_keys[j])) key = j;
        const char *topic = key >= 0 ? privacy_names[key] : g_str_equal(field, "added") ? "Connection added" :
            g_str_equal(field, "removed") ? "Connection removed" : g_str_equal(field, "type") ? "Connection type changed" : "Shared settings changed";
        g_autofree gchar *title = g_strdup_printf("%s · %s", name, topic);
        const char *recorded = string_member(finding, "recorded", expected);
        g_autofree gchar *summary = g_str_equal(field, "shared") ?
            g_strdup("Review the shared settings separately from individual connections.") :
            !g_str_equal(recorded, expected) ?
            g_strdup_printf("Recorded %s. %s expects %s. Ubuntu has %s.", recorded, profile, expected, saved) :
            g_strdup_printf("%s expects %s. Ubuntu has %s.", profile, expected, saved);
        GtkWidget *buttons = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
        gboolean actionable = key >= 0 && item && string_member(item, "token", NULL) && !g_str_equal(id, "unmanaged");
        if (actionable) {
            g_autofree gchar *restore = g_strdup_printf("Restore %s", expected);
            g_autofree gchar *keep = g_strdup_printf("Keep %s in %s", saved, profile);
            guint wanted = privacy_value(object_member(item, "expected"), key);
            guint actual = privacy_value(item, key);
            if (wanted < 2 && wanted != actual)
                gtk_box_append(GTK_BOX(buttons), privacy_resolution(app, uuid, key, "restore", restore));
            if (actual < 2)
                gtk_box_append(GTK_BOX(buttons), privacy_resolution(app, uuid, key, "accept", keep));
        }
        GtkWidget *row = control_row(title, summary, buttons);
        g_object_set_data_full(G_OBJECT(row), "uuid", g_strdup(uuid), g_free);
        g_object_set_data(G_OBJECT(row), "field", GINT_TO_POINTER(key + 1));
        gtk_list_box_append(app->privacy_findings, row);
    }
    gtk_widget_set_visible(GTK_WIDGET(app->privacy_findings), gtk_widget_get_first_child(GTK_WIDGET(app->privacy_findings)) != NULL);
}

static void privacy_reconcile_clicked(GtkButton *button, gpointer data)
{
    (void)button;
    App *app = data;
    const char *args[] = {"connections", "reconcile"};
    start_action(app, "Review external network changes", "Compare current saved NetworkManager settings with OctoShield's record. Accepting changes updates tracking only and retains the original recovery baseline.", TRUE, TRUE, G_N_ELEMENTS(args), args);
}

static void privacy_reconnect_clicked(GtkButton *button, gpointer data)
{
    (void)button;
    App *app = data;
    JsonObject *connection = selected_connection(app);
    if (!app->connections_loaded || !connection || app->privacy_target) return;
    gboolean active = boolean_member(connection, "active");
    if (active && !boolean_member(object_member(connection, "runtime"), "reconnect")) return;
    const char *args[] = {"connections", active ? "reconnect" : "connect", string_member(connection, "uuid", ""), string_member(connection, "token", "")};
    start_action(app, active ? "Reconnect selected network" : "Connect to selected network",
        "Switching networks can interrupt downloads, calls and remote sessions.", TRUE, TRUE, G_N_ELEMENTS(args), args);
}

static void build_privacy(App *app)
{
    GtkWidget *page = page_new(app, "privacy", "Connection privacy", "Review changed settings and choose when to connect.");
    app->privacy_findings = GTK_LIST_BOX(gtk_list_box_new());
    gtk_list_box_set_selection_mode(app->privacy_findings, GTK_SELECTION_NONE);
    gtk_widget_add_css_class(GTK_WIDGET(app->privacy_findings), "boxed-list");
    gtk_box_append(GTK_BOX(page), GTK_WIDGET(app->privacy_findings));
    gtk_widget_set_visible(GTK_WIDGET(app->privacy_findings), FALSE);
    GtkWidget *group = group_new(page, "Saved connections", NULL);
    app->privacy_connection = GTK_DROP_DOWN(gtk_drop_down_new(NULL, NULL));
    bound_dropdown(app->privacy_connection);
    g_ptr_array_add(app->operation_widgets, app->privacy_connection);
    app->privacy_connect = gtk_button_new_with_label("Connect…");
    g_signal_connect(app->privacy_connect, "clicked", G_CALLBACK(privacy_reconnect_clicked), app);
    gtk_widget_set_visible(app->privacy_connect, FALSE);
    GtkWidget *connection = control_row("Connection", NULL, GTK_WIDGET(app->privacy_connection));
    adw_action_row_add_suffix(ADW_ACTION_ROW(connection), app->privacy_connect);
    gtk_widget_set_valign(app->privacy_connect, GTK_ALIGN_CENTER);
    group_add(group, connection);
    app->privacy_summary = GTK_LABEL(text_label("Refresh connections to inspect your networks.", "dim-label"));
    gtk_box_append(GTK_BOX(page), GTK_WIDGET(app->privacy_summary));
    GtkWidget *pages = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    app->privacy_first = managed_button(app, "First connections", G_CALLBACK(privacy_page_clicked));
    app->privacy_next = managed_button(app, "Next connections", G_CALLBACK(privacy_page_clicked));
    gtk_box_append(GTK_BOX(pages), app->privacy_first);
    gtk_box_append(GTK_BOX(pages), app->privacy_next);
    gtk_widget_set_visible(app->privacy_first, FALSE);
    gtk_widget_set_visible(app->privacy_next, FALSE);
    gtk_box_append(GTK_BOX(page), pages);
    group = group_new(page, "Privacy choices", "Review changes together. Automatic connection needs no reconnect. Address changes can affect registered devices.");
    app->privacy_autoconnect = GTK_DROP_DOWN(gtk_drop_down_new_from_strings((const char *const[]){"Connect automatically", "Connect manually", "Other / unknown · choose…", NULL}));
    app->privacy_discovery = GTK_DROP_DOWN(gtk_drop_down_new_from_strings((const char *const[]){"Allow local name discovery", "Disable local name discovery", "Other / unknown · choose…", NULL}));
    app->privacy_mac = GTK_DROP_DOWN(gtk_drop_down_new_from_strings((const char *const[]){"Private stable address", "Hardware address", "Other / unknown · choose…", NULL}));
    for (guint i = 0; i < 3; i++) {
        GtkDropDown *choice = privacy_field(app, i);
        gtk_drop_down_set_selected(choice, 2);
        g_signal_connect_swapped(choice, "notify::selected", G_CALLBACK(privacy_changed), app);
        GtkWidget *row = control_row(privacy_names[i], NULL, GTK_WIDGET(choice));
        app->privacy_rows[i] = ADW_ACTION_ROW(row);
        if (i == 2) app->privacy_mac_row = row;
        group_add(group, row);
    }
    GtkWidget *buttons = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_halign(buttons, GTK_ALIGN_END);
    app->privacy_discard = gtk_button_new_with_label("Discard edits");
    g_signal_connect(app->privacy_discard, "clicked", G_CALLBACK(privacy_discard_clicked), app);
    gtk_box_append(GTK_BOX(buttons), app->privacy_discard);
    gtk_box_append(GTK_BOX(buttons), managed_button(app, "Retry", G_CALLBACK(connections_refresh_clicked)));
    app->privacy_save = gtk_button_new_with_label("Review changes");
    gtk_widget_add_css_class(app->privacy_save, "suggested-action");
    g_signal_connect(app->privacy_save, "clicked", G_CALLBACK(privacy_save_clicked), app);
    gtk_box_append(GTK_BOX(buttons), app->privacy_save);
    gtk_box_append(GTK_BOX(page), buttons);
    GtkWidget *details = gtk_expander_new("Configuration sources and comparison record");
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_expander_set_child(GTK_EXPANDER(details), box);
    gtk_box_append(GTK_BOX(page), details);
    group = group_new(box, "", NULL);
    group_add(group, control_row("Review external changes", "Updates the comparison record only. Use Keep above to save a profile preference.", managed_button(app, "Review…", G_CALLBACK(privacy_reconcile_clicked))));
    app->privacy_source = GTK_LABEL(text_label("Configuration sources appear after inspection.", "dim-label"));
    gtk_label_set_selectable(app->privacy_source, TRUE); gtk_box_append(GTK_BOX(box), GTK_WIDGET(app->privacy_source));
    g_signal_connect(app->privacy_connection, "notify::selected", G_CALLBACK(privacy_selected), app);
}

static void container_plan_clicked(GtkButton *button, gpointer data)
{
    App *app = data;
    const char *id = g_object_get_data(G_OBJECT(button), "container-id");
    if (!octoshield_token_valid(id)) return;
    const char *args[] = {"containers", "plan", id};
    start_action(app, "Review container local access", "Inspect this Compose service using your normal user account. No files or containers change during this review.", FALSE, FALSE, G_N_ELEMENTS(args), args);
}

static void container_apply_clicked(GtkButton *button, gpointer data)
{
    (void)button;
    App *app = data;
    const char *id = string_member(app->container_plan, "id", "");
    const char *token = string_member(app->container_plan, "token", "");
    if (!octoshield_token_valid(id) || !octoshield_token_valid(token)) return;
    const char *args[] = {"containers", "localize", id, token};
    start_action(app, "Restrict container to this computer", string_member(app->container_plan, "summary", "Apply the reviewed localhost binding and recreate only this service. Connections to it may be interrupted."), FALSE, TRUE, G_N_ELEMENTS(args), args);
}

static gboolean show_container_plan(App *app, JsonObject *root)
{
    const char *id = string_member(root, "id", "");
    const char *token = string_member(root, "token", "");
    if (!octoshield_token_valid(id) || !octoshield_token_valid(token)) return FALSE;
    static const char *const bindings[][2] = {{"current", "Current host bindings"}, {"proposed", "Proposed host bindings"}};
    for (guint i = 0; i < G_N_ELEMENTS(bindings); i++) {
        JsonArray *items = array_member(root, bindings[i][0]);
        if (!items || !json_array_get_length(items) || json_array_get_length(items) > 64) return FALSE;
        for (guint j = 0; j < json_array_get_length(items); j++) {
            JsonNode *node = json_array_get_element(items, j);
            if (!JSON_NODE_HOLDS_VALUE(node) || json_node_get_value_type(node) != G_TYPE_STRING || !*json_node_get_string(node)) return FALSE;
        }
    }
    g_clear_pointer(&app->container_plan, json_object_unref);
    app->container_plan = json_object_ref(root);
    clear_list(app->diagnostics_findings);
    g_autofree gchar *title = octoshield_text_sanitize(string_member(root, "title", "Restrict this service to your computer"), -1);
    g_autofree gchar *summary = octoshield_text_sanitize(string_member(root, "summary", "Review the exact source and affected service."), -1);
    gtk_label_set_text(app->diagnostics_title, title); gtk_label_set_text(app->diagnostics_summary, summary);
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_widget_set_margin_top(box, 16); gtk_widget_set_margin_bottom(box, 16); gtk_widget_set_margin_start(box, 16); gtk_widget_set_margin_end(box, 16);
    for (guint i = 0; i < G_N_ELEMENTS(bindings); i++) {
        JsonArray *items = array_member(root, bindings[i][0]);
        gtk_box_append(GTK_BOX(box), text_label(bindings[i][1], "heading"));
        for (guint j = 0; j < json_array_get_length(items); j++) {
            g_autofree gchar *safe = octoshield_text_sanitize(json_array_get_string_element(items, j), -1);
            gtk_box_append(GTK_BOX(box), text_label(safe, NULL));
        }
    }
    GtkWidget *expander = gtk_expander_new("Configuration and deployment command");
    GtkWidget *details = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_expander_set_child(GTK_EXPANDER(expander), details);
    static const char *const fields[][2] = {{"warning", "Before applying"}, {"override_path", "Local access override"}, {"snapshot_path", "Applied configuration"}, {"command", "Future deployment command"}};
    for (guint i = 0; i < G_N_ELEMENTS(fields); i++) {
        const char *value = string_member(root, fields[i][0], "");
        if (!*value) continue;
        GtkBox *section = GTK_BOX(i == 0 ? box : details);
        gtk_box_append(section, text_label(fields[i][1], "heading"));
        g_autofree gchar *safe = octoshield_text_sanitize(value, -1);
        GtkWidget *label = text_label(safe, NULL);
        gtk_label_set_selectable(GTK_LABEL(label), TRUE);
        gtk_box_append(section, label);
    }
    gtk_box_append(GTK_BOX(box), expander);
    GtkWidget *apply = gtk_button_new_with_label("Restrict to this computer…");
    app->container_apply = apply;
    gtk_widget_add_css_class(apply, "suggested-action");
    g_signal_connect(apply, "clicked", G_CALLBACK(container_apply_clicked), app);
    gtk_box_append(GTK_BOX(box), apply); gtk_list_box_append(app->diagnostics_findings, box);
    return TRUE;
}

static gboolean show_diagnostics(App *app, JsonObject *root)
{
    JsonArray *findings = array_member(root, "findings");
    if (findings == NULL || json_array_get_length(findings) > 20) return FALSE;
    gint64 offset = 0, total = json_array_get_length(findings), next = 0;
    if (json_object_has_member(root, "offset") && (!session_integer(root, "offset", &offset) || offset < 0 || offset > 9999)) return FALSE;
    if (json_object_has_member(root, "total") && (!session_integer(root, "total", &total) || total < 0 || total > 10000)) return FALSE;
    if (boolean_member(root, "truncated") && (!session_integer(root, "next_offset", &next) ||
        next <= offset || next >= total || next != offset + json_array_get_length(findings))) return FALSE;
    g_clear_pointer(&app->container_plan, json_object_unref);
    app->container_apply = NULL;
    g_autofree gchar *title = octoshield_text_sanitize(string_member(root, "title", "Protection details"), -1);
    g_autofree gchar *summary = octoshield_text_sanitize(string_member(root, "summary", "Review the observed evidence and next steps."), -1);
    gtk_label_set_text(app->diagnostics_title, title);
    if (offset || next) {
        g_autofree gchar *range = json_array_get_length(findings) ?
            g_strdup_printf("%s Showing %u–%u of %u findings.", summary, (guint)offset + 1,
                            (guint)offset + json_array_get_length(findings), (guint)total) :
            g_strdup("The inventory has changed. Inspect this area again.");
        gtk_label_set_text(app->diagnostics_summary, range);
    } else gtk_label_set_text(app->diagnostics_summary, summary);
    clear_list(app->diagnostics_findings);
    for (guint i = 0; i < json_array_get_length(findings); i++) {
        JsonNode *node = json_array_get_element(findings, i);
        if (!JSON_NODE_HOLDS_OBJECT(node)) continue;
        JsonObject *finding = json_node_get_object(node);
        GtkWidget *row = adw_expander_row_new();
        adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row), FALSE);
        g_autofree gchar *heading = octoshield_text_sanitize(string_member(finding, "title", "Observation"), -1);
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), heading);
        const char *state = string_member(finding, "state", "unknown");
        adw_expander_row_set_subtitle(ADW_EXPANDER_ROW(row), g_str_equal(string_member(root, "topic", ""), "forwarding") ? "Network context" :
            g_str_equal(state, "active") ? "Verified within the stated scope" : g_str_equal(state, "partial") ? "Review this difference" : g_str_equal(state, "unsupported") ? "Not available on this system" : "Inspection limits or further review");
        GtkWidget *content = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
        gtk_widget_set_margin_top(content, 12); gtk_widget_set_margin_bottom(content, 16);
        gtk_widget_set_margin_start(content, 18); gtk_widget_set_margin_end(content, 18);
        static const char *const fields[] = {"detail", "action"};
        static const char *const labels[] = {"What was found", "Next step"};
        for (guint j = 0; j < G_N_ELEMENTS(fields); j++) {
            const char *value = string_member(finding, fields[j], "");
            if (*value == '\0') continue;
            gtk_box_append(GTK_BOX(content), text_label(labels[j], "heading"));
            g_autofree gchar *safe = octoshield_text_sanitize(value, -1);
            GtkWidget *label = text_label(safe, NULL); gtk_label_set_selectable(GTK_LABEL(label), TRUE);
            gtk_box_append(GTK_BOX(content), label);
        }
        const char *source = string_member(finding, "source", "");
        if (*source) {
            GtkWidget *details = gtk_expander_new("Configuration source");
            g_autofree gchar *safe = octoshield_text_sanitize(source, -1);
            GtkWidget *label = text_label(safe, NULL);
            gtk_label_set_selectable(GTK_LABEL(label), TRUE);
            gtk_expander_set_child(GTK_EXPANDER(details), label);
            gtk_box_append(GTK_BOX(content), details);
        }
        const char *token = string_member(finding, "service_token", "");
        if (g_str_equal(string_member(root, "topic", ""), "services") && octoshield_token_valid(token)) {
            GtkWidget *button = gtk_button_new_with_label("Recheck this service");
            g_object_set_data_full(G_OBJECT(button), "service-token", g_strdup(token), g_free);
            g_signal_connect(button, "clicked", G_CALLBACK(service_recheck_clicked), app);
            gtk_box_append(GTK_BOX(content), button);
        }
        const char *id = string_member(finding, "container_id", "");
        if (g_str_equal(string_member(finding, "fix", ""), "localize") && octoshield_token_valid(id)) {
            GtkWidget *button = gtk_button_new_with_label("Review local-only access…");
            g_object_set_data_full(G_OBJECT(button), "container-id", g_strdup(id), g_free);
            g_signal_connect(button, "clicked", G_CALLBACK(container_plan_clicked), app);
            gtk_box_append(GTK_BOX(content), button);
        }
        adw_expander_row_add_row(ADW_EXPANDER_ROW(row), content);
        adw_expander_row_set_expanded(ADW_EXPANDER_ROW(row), i == 0);
        gtk_list_box_append(app->diagnostics_findings, row);
    }
    if (next || offset || *app->diagnostics_target) {
        GtkWidget *more = gtk_button_new_with_label(next ? "Next findings" : offset ? "Back to first findings" : "Show all findings");
        g_object_set_data(G_OBJECT(more), "offset", GUINT_TO_POINTER((guint)next));
        g_signal_connect(more, "clicked", G_CALLBACK(diagnostics_more_clicked), app);
        gtk_list_box_append(app->diagnostics_findings, more);
    }
    return TRUE;
}

static void build_diagnostics(App *app)
{
    GtkWidget *page = page_new(app, "diagnostics", "Details & fixes", "Inspect the evidence, locate configuration and review the precise next step. Coverage limits are stated explicitly.");
    app->diagnostics_title = GTK_LABEL(text_label("Choose an area to inspect", "title-2"));
    app->diagnostics_summary = GTK_LABEL(text_label("Details are read through your unlocked administrator session. Configuration sources are not published in the public status cache.", "dim-label"));
    gtk_box_append(GTK_BOX(page), GTK_WIDGET(app->diagnostics_title)); gtk_box_append(GTK_BOX(page), GTK_WIDGET(app->diagnostics_summary));
    app->diagnostics_findings = GTK_LIST_BOX(gtk_list_box_new()); gtk_list_box_set_selection_mode(app->diagnostics_findings, GTK_SELECTION_NONE);
    gtk_widget_add_css_class(GTK_WIDGET(app->diagnostics_findings), "boxed-list"); gtk_box_append(GTK_BOX(page), GTK_WIDGET(app->diagnostics_findings));
    GtkWidget *group = group_new(page, "Inspect an area", "Inspection does not change disk encryption, stop containers or disable forwarding.");
    static const char *const topics[][2] = {{"disk_encryption", "Storage encryption"}, {"secure_boot", "Secure Boot"}, {"thunderbolt", "Thunderbolt and USB4"}, {"containers", "Docker ports and configuration"}, {"forwarding", "Forwarding and firewall paths"}, {"network", "Connection privacy evidence"}};
    for (guint i = 0; i < G_N_ELEMENTS(topics); i++) {
        GtkWidget *button = managed_button(app, "Inspect", G_CALLBACK(review_status_clicked));
        g_object_set_data(G_OBJECT(button), "topic", (gpointer)topics[i][0]);
        group_add(group, control_row(topics[i][1], NULL, button));
    }
}

static void access_profile_changed(GObject *object, GParamSpec *property, gpointer data)
{
    (void)object; (void)property;
    App *app = data;
    if (app->operation != NULL || app->access_syncing) return;
    app->access_profile_initialized = TRUE;
    app->access_profile_invalid = selected_profile(app, app->access_profile) == NULL;
    if (app->access_edit_id != NULL) access_cancel_edit(NULL, app);
    access_clear_rules(app);
    access_invalidate(app, "Inspect this selected profile's current firewall state before changing permissions. Your draft values are retained.");
    gtk_label_set_text(app->access_summary, "Refresh to inspect this profile's saved permissions and active state.");
    if (app->auth_required && administrator_ready(app)) queue_private_refresh(app, ACCESS_INSPECTION);
}

static void build_office(App *app)
{
    GtkWidget *page = page_new(app, "office", "Access & exceptions", "Incoming firewall permissions apply to the host. Starting a service and forwarding Docker traffic are separate decisions.");
    GtkWidget *group = group_new(page, "Active permissions", NULL);
    app->access_profile = GTK_DROP_DOWN(profile_selector(app));
    gtk_drop_down_set_selected(app->access_profile, GTK_INVALID_LIST_POSITION);
    group_add(group, control_row("Firewall profile", NULL, GTK_WIDGET(app->access_profile)));
    app->access_stamp = GTK_LABEL(text_label("", "dim-label"));
    adw_preferences_group_set_header_suffix(ADW_PREFERENCES_GROUP(group), GTK_WIDGET(app->access_stamp));
    app->access_summary = GTK_LABEL(text_label("Refresh to inspect saved permissions and their observed state.", "dim-label"));
    gtk_widget_set_margin_top(GTK_WIDGET(app->access_summary), 6);
    gtk_widget_set_margin_bottom(GTK_WIDGET(app->access_summary), 6);
    group_add(group, GTK_WIDGET(app->access_summary));
    app->access_rules = GTK_LIST_BOX(gtk_list_box_new());
    gtk_list_box_set_selection_mode(app->access_rules, GTK_SELECTION_NONE);
    gtk_widget_add_css_class(GTK_WIDGET(app->access_rules), "boxed-list");
    group_add(group, GTK_WIDGET(app->access_rules));
    app->access_pending = group_new(page, "Saved or unverified permissions", NULL);
    app->access_saved = GTK_LIST_BOX(gtk_list_box_new());
    gtk_list_box_set_selection_mode(app->access_saved, GTK_SELECTION_NONE);
    gtk_widget_add_css_class(GTK_WIDGET(app->access_saved), "boxed-list");
    group_add(app->access_pending, GTK_WIDGET(app->access_saved));
    gtk_widget_set_visible(app->access_pending, FALSE);
    app->access_recovery = group = group_new(page, "Firewall recovery", "These actions leave your unsent permission draft unchanged.");
    app->access_recovery_summary = GTK_LABEL(text_label("Firewall state needs inspection", "heading"));
    group_add(group, GTK_WIDGET(app->access_recovery_summary));
    app->access_recovery_detail = GTK_LABEL(text_label("Inspect to see the recorded assignment, current evidence and available recovery choices.", "dim-label"));
    gtk_label_set_selectable(app->access_recovery_detail, TRUE);
    group_add(group, GTK_WIDGET(app->access_recovery_detail));
    GtkWidget *recovery_buttons = gtk_flow_box_new();
    gtk_flow_box_set_selection_mode(GTK_FLOW_BOX(recovery_buttons), GTK_SELECTION_NONE);
    gtk_flow_box_set_min_children_per_line(GTK_FLOW_BOX(recovery_buttons), 1);
    gtk_flow_box_set_max_children_per_line(GTK_FLOW_BOX(recovery_buttons), 2);
    gtk_flow_box_set_row_spacing(GTK_FLOW_BOX(recovery_buttons), 4);
    gtk_flow_box_set_column_spacing(GTK_FLOW_BOX(recovery_buttons), 6);
    app->access_apply = GTK_BUTTON(managed_button(app, "Review and apply profile…", G_CALLBACK(access_recovery_clicked)));
    app->access_restore = GTK_BUTTON(managed_button(app, "Restore original firewall…", G_CALLBACK(access_recovery_clicked)));
    app->access_reconcile = GTK_BUTTON(managed_button(app, "Review external changes…", G_CALLBACK(access_recovery_clicked)));
    app->access_last_change = GTK_BUTTON(managed_button(app, "View last change", G_CALLBACK(access_recovery_clicked)));
    g_object_set_data(G_OBJECT(app->access_apply), "access-recovery", "recover");
    g_object_set_data(G_OBJECT(app->access_restore), "access-recovery", "restore");
    g_object_set_data(G_OBJECT(app->access_reconcile), "access-recovery", "reconcile");
    g_object_set_data(G_OBJECT(app->access_last_change), "access-recovery", "last-change");
    GtkWidget *recovery_actions[] = {GTK_WIDGET(app->access_apply), GTK_WIDGET(app->access_restore), GTK_WIDGET(app->access_reconcile), GTK_WIDGET(app->access_last_change)};
    for (guint i = 0; i < G_N_ELEMENTS(recovery_actions); i++) gtk_flow_box_insert(GTK_FLOW_BOX(recovery_buttons), recovery_actions[i], -1);
    group_add(group, recovery_buttons);
    app->access_failure = GTK_EXPANDER(gtk_expander_new("Last unsuccessful firewall operation · retained details"));
    GtkWidget *failure_scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(failure_scroll), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_min_content_height(GTK_SCROLLED_WINDOW(failure_scroll), 160);
    gtk_scrolled_window_set_max_content_height(GTK_SCROLLED_WINDOW(failure_scroll), 240);
    GtkWidget *failure_view = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(failure_view), FALSE);
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(failure_view), GTK_WRAP_WORD_CHAR);
    app->access_failure_log = gtk_text_view_get_buffer(GTK_TEXT_VIEW(failure_view));
    gtk_text_buffer_set_enable_undo(app->access_failure_log, FALSE);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(failure_scroll), failure_view);
    gtk_expander_set_child(app->access_failure, failure_scroll);
    gtk_box_append(GTK_BOX(page), GTK_WIDGET(app->access_failure));
    gtk_widget_set_visible(GTK_WIDGET(app->access_failure), FALSE);
    app->access_form = GTK_EXPANDER(gtk_expander_new("Allow service"));
    gtk_widget_add_css_class(GTK_WIDGET(app->access_form), "shield-card");
    gtk_box_append(GTK_BOX(page), GTK_WIDGET(app->access_form));
    GtkWidget *form = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_margin_top(form, 8);
    gtk_expander_set_child(app->access_form, form);
    app->access_editing = GTK_LABEL(text_label("", "dim-label"));
    gtk_widget_set_visible(GTK_WIDGET(app->access_editing), FALSE);
    gtk_box_append(GTK_BOX(form), GTK_WIDGET(app->access_editing));
    group = group_new(form, "", NULL);
    app->access_preset = GTK_DROP_DOWN(gtk_drop_down_new_from_strings((const char *const[]){"Web server · HTTP + HTTPS", "Incoming SSH", "Custom ports…", NULL}));
    group_add(group, control_row("Service", NULL, GTK_WIDGET(app->access_preset)));
    app->access_custom = group_new(form, "", NULL);
    app->access_ports = GTK_EDITABLE(input_row(app->access_custom, "Ports · for example 8080,8443"));
    app->access_protocol = GTK_DROP_DOWN(gtk_drop_down_new_from_strings((const char *const[]){"TCP", "UDP", NULL}));
    group_add(app->access_custom, control_row("Protocol", NULL, GTK_WIDGET(app->access_protocol)));
    group = group_new(form, "", NULL);
    app->access_scope = GTK_DROP_DOWN(gtk_drop_down_new_from_strings((const char *const[]){"Subnet and interface", "Specific address or subnet…", "Any network · unrestricted", NULL}));
    group_add(group, control_row("Who may connect?", NULL, GTK_WIDGET(app->access_scope)));
    app->access_network = GTK_DROP_DOWN(gtk_drop_down_new(NULL, NULL));
    bound_dropdown(app->access_network);
    app->access_network_row = control_row("Selected subnet and interface", "Other networks can reuse these values. Stop sharing before switching networks.", GTK_WIDGET(app->access_network));
    group_add(group, app->access_network_row);
    app->access_address = group_new(form, "Custom scope", "Enter an IPv4 or IPv6 address or subnet and an interface name. Use any to include all interfaces.");
    app->access_source = GTK_EDITABLE(input_row(app->access_address, "Source address or subnet"));
    app->access_interface = GTK_EDITABLE(input_row(app->access_address, "Incoming interface"));
    group = group_new(form, "", NULL);
    app->access_duration = GTK_DROP_DOWN(gtk_drop_down_new_from_strings((const char *const[]){"30 minutes", "1 hour", "4 hours", "Until I revoke it", NULL}));
    group_add(group, control_row("How long?", "Timed access starts on approval. Reloading the firewall or rebooting can end it early.", GTK_WIDGET(app->access_duration)));
    app->access_disconnect = GTK_CHECK_BUTTON(gtk_check_button_new());
    GtkWidget *disconnect = control_row("Stop sharing when this network disconnects",
        "Unexpected disconnects can delay cleanup. The timer still limits access.", GTK_WIDGET(app->access_disconnect));
    adw_action_row_set_activatable_widget(ADW_ACTION_ROW(disconnect), GTK_WIDGET(app->access_disconnect));
    group_add(group, disconnect);
    access_set_duration(app, 0, TRUE);
    GtkWidget *buttons = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_halign(buttons, GTK_ALIGN_END);
    gtk_box_append(GTK_BOX(buttons), managed_button(app, "Cancel", G_CALLBACK(access_cancel_edit)));
    app->access_submit = GTK_BUTTON(managed_button(app, "Review and allow access", G_CALLBACK(access_allow_clicked)));
    gtk_widget_add_css_class(GTK_WIDGET(app->access_submit), "suggested-action");
    gtk_box_append(GTK_BOX(buttons), GTK_WIDGET(app->access_submit));
    gtk_box_append(GTK_BOX(form), buttons);
    GtkWidget *fields[] = {GTK_WIDGET(app->access_preset), GTK_WIDGET(app->access_scope), GTK_WIDGET(app->access_network), GTK_WIDGET(app->access_protocol), GTK_WIDGET(app->access_duration), disconnect, GTK_WIDGET(app->access_ports), GTK_WIDGET(app->access_source), GTK_WIDGET(app->access_interface)};
    for (guint i = 0; i < G_N_ELEMENTS(fields); i++) g_ptr_array_add(app->operation_widgets, fields[i]);
    g_signal_connect(app->access_preset, "notify::selected", G_CALLBACK(access_choices_changed), app);
    g_signal_connect(app->access_scope, "notify::selected", G_CALLBACK(access_choices_changed), app);
    g_signal_connect(app->access_duration, "notify::selected", G_CALLBACK(access_choices_changed), app);
    g_signal_connect(app->access_profile, "notify::selected", G_CALLBACK(access_profile_changed), app);
    access_choices_changed(NULL, NULL, app);
    GtkWidget *advanced = gtk_expander_new("Enable and start a service");
    gtk_widget_add_css_class(advanced, "shield-card");
    gtk_box_append(GTK_BOX(page), advanced);
    GtkWidget *service_form = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_expander_set_child(GTK_EXPANDER(advanced), service_form);
    group = group_new(service_form, "", "This unmasks, enables and starts the service. It leaves firewall permissions unchanged.");
    static const char *const services[] = {"SSH · ssh.service", "Local discovery · avahi-daemon.service", "Bluetooth · bluetooth.service", "Printing · cups.service", NULL};
    GtkWidget *service = gtk_drop_down_new_from_strings(services);
    group_add(group, control_row("Service", NULL, service));
    GtkWidget *start = managed_button(app, "Enable and start…", G_CALLBACK(start_service_clicked));
    g_object_set_data(G_OBJECT(start), "service", service);
    gtk_widget_set_halign(start, GTK_ALIGN_END);
    gtk_box_append(GTK_BOX(service_form), start);
}

static void build_updates(App *app)
{
    app->updates_window = GTK_WINDOW(gtk_window_new());
    gtk_window_set_title(app->updates_window, "OctoShield updates");
    gtk_window_set_transient_for(app->updates_window, app->window);
    gtk_window_set_destroy_with_parent(app->updates_window, TRUE);
    gtk_window_set_hide_on_close(app->updates_window, TRUE);
    gtk_window_set_default_size(app->updates_window, 440, -1);
    gtk_window_set_titlebar(app->updates_window, gtk_header_bar_new());
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_window_set_child(app->updates_window, box);
    gtk_widget_set_margin_top(box, 20);
    gtk_widget_set_margin_bottom(box, 20);
    gtk_widget_set_margin_start(box, 20);
    gtk_widget_set_margin_end(box, 20);
    gtk_box_append(GTK_BOX(box), text_label("Installed version " OCTOSHIELD_VERSION, "title-3"));
    app->update_status = GTK_LABEL(text_label("", NULL));
    gtk_box_append(GTK_BOX(box), GTK_WIDGET(app->update_status));
    app->update_check = action_button(app, "update-check", "Check for updates", FALSE);
    gtk_box_append(GTK_BOX(box), app->update_check);
    app->update_link = GTK_LINK_BUTTON(gtk_link_button_new(""));
    gtk_box_append(GTK_BOX(box), GTK_WIDGET(app->update_link));
    release_reset(app, "Check the official GitHub release when you choose. Open a downloaded Debian package with Ubuntu’s installer.");
}

static void build_monitoring(App *app)
{
    GtkWidget *page = page_new(app, "monitoring", "Monitoring", "Review the system collector and choose whether to receive alerts in your session.");
    GtkWidget *group = group_new(page, "System event collector", NULL);
    app->collector_toggle = action_button(app, "monitor", "Enable…", FALSE);
    app->collector_state = ADW_ACTION_ROW(control_row("Security event monitoring", NULL, app->collector_toggle));
    group_add(group, GTK_WIDGET(app->collector_state));
    group_add(group, action_row(app, "monitor-status", "Inspect", "dialog-information-symbolic"));
    group = group_new(page, "Alerts since the collector started", "Repeated firewall blocks, authentication failures and USBGuard denials can trigger alerts. These counts do not establish a compromise.");
    app->monitor_counts = GTK_LABEL(text_label("", NULL));
    gtk_box_append(GTK_BOX(page), GTK_WIDGET(app->monitor_counts));
    group_add(group, action_row(app, "monitor-logs", "View", "text-x-generic-symbolic"));
    group = group_new(page, "Your desktop notifications", "GNOME notification settings and Do Not Disturb can affect delivery. Device approval prompts are separate.");
    app->notify_toggle = action_button(app, "notify-enable", "Enable…", FALSE);
    app->notify_state = ADW_ACTION_ROW(control_row("Desktop alerts", NULL, app->notify_toggle));
    group_add(group, GTK_WIDGET(app->notify_state));
    group_add(group, action_row(app, "notify-status", "Inspect", "dialog-information-symbolic"));
    desktop_preference(app, "");
    show_monitoring(app, NULL);
}

static void activity_open(GtkButton *button, gpointer data)
{
    const char *args[] = {"backup-show", g_object_get_data(G_OBJECT(button), "transaction")};
    start_action(data, "Inspect change record", NULL, TRUE, FALSE, G_N_ELEMENTS(args), args);
}

static gboolean show_activity(App *app, JsonObject *root)
{
    JsonArray *records = array_member(root, "records");
    if (!records || json_array_get_length(records) > 50 || !boolean_member_valid(root, "incomplete")) return FALSE;
    clear_list(app->history);
    for (guint i = 0; i < json_array_get_length(records); i++) {
        JsonNode *node = json_array_get_element(records, i);
        JsonObject *record = JSON_NODE_HOLDS_OBJECT(node) ? json_node_get_object(node) : NULL;
        const char *id = string_member(record, "id", "");
        const char *action = string_member(record, "action", "");
        const char *outcome = string_member(record, "outcome", "");
        const char *args[] = {"backup-show", id};
        g_auto(GStrv) checked = octoshield_action_argv(TRUE, G_N_ELEMENTS(args), args, NULL);
        if (!checked || !*action || strlen(action) > 210 || !*outcome || strlen(outcome) > 64) {
            clear_list(app->history);
            return FALSE;
        }
        g_autofree gchar *title = octoshield_text_sanitize(action, -1);
        title[0] = g_ascii_toupper(title[0]);
        g_autofree gchar *result = octoshield_text_sanitize(outcome, -1);
        g_autofree gchar *summary = g_strdup_printf("%.4s-%.2s-%.2s  %.2s:%.2s:%.2s UTC · %s",
            id, id + 4, id + 6, id + 9, id + 11, id + 13, result);
        GtkWidget *open = gtk_button_new_with_label("Inspect");
        g_object_set_data_full(G_OBJECT(open), "transaction", g_strdup(id), g_free);
        g_signal_connect(open, "clicked", G_CALLBACK(activity_open), app);
        gtk_list_box_append(app->history, control_row(title, summary, open));
    }
    gtk_label_set_text(app->history_note, boolean_member(root, "incomplete") ?
        "Some records are older than the latest 50 or could not be verified. Only verified records appear here." :
        json_array_get_length(records) ? "Newest first. Records show what happened. Original settings are restored separately." :
        "No system changes have been recorded.");
    return TRUE;
}

static void build_recovery(App *app)
{
    GtkWidget *page = page_new(app, "recovery", "Recovery", "Inspect previous changes and review what would be restored.");
    app->unfinished = group_new(page, "Incomplete operations", "Check the affected protection before retrying or restoring it.");
    gtk_widget_set_visible(app->unfinished, FALSE);
    GtkWidget *group = group_new(page, "Activity", "Private system records. A log entry alone cannot restore settings.");
    adw_preferences_group_set_header_suffix(ADW_PREFERENCES_GROUP(group), action_button(app, "backups", "Refresh", FALSE));
    app->history_note = GTK_LABEL(text_label("Refresh to inspect recent changes.", "dim-label"));
    group_add(group, GTK_WIDGET(app->history_note));
    app->history = GTK_LIST_BOX(gtk_list_box_new());
    gtk_list_box_set_selection_mode(app->history, GTK_SELECTION_NONE);
    gtk_widget_add_css_class(GTK_WIDGET(app->history), "boxed-list");
    group_add(group, GTK_WIDGET(app->history));

    group = group_new(page, "Restore original settings",
        "Restore one protection to its state before OctoShield managed it. Missing or conflicting baselines require review.");
    for (guint i = 0; i < G_N_ELEMENTS(main_checks); i++) {
        const char *key = main_checks[i].key;
        GtkWidget *review = managed_button(app, "Review", G_CALLBACK(review_status_clicked));
        g_object_set_data(G_OBJECT(review), "topic", (gpointer)key);
        app->unfinished_rows[i] = ADW_ACTION_ROW(control_row(main_checks[i].title, NULL, review));
        group_add(app->unfinished, GTK_WIDGET(app->unfinished_rows[i]));
        GtkWidget *restore = profile_button(app, "Restore…", PROFILE_RESTORE, NULL, key);
        app->restore_rows[i] = ADW_ACTION_ROW(control_row(main_checks[i].title, main_checks[i].effect, restore));
        group_add(group, GTK_WIDGET(app->restore_rows[i]));
    }
    app->repair_group = group_new(page, "Retired settings", NULL);
    group_add(app->repair_group, status_row(app, "recovery", "repairs", "Previous sudo timeout"));
    app->repair_action = action_row(app, "repair", "Review…", "preferences-system-symbolic");
    group_add(app->repair_group, app->repair_action);
    gtk_widget_set_visible(app->repair_group, FALSE);
    gtk_widget_set_visible(app->repair_action, FALSE);

    group = group_new(page, "Recovery information", "Desktop preferences have their own private restore action in Profiles & protection.");
    group_add(group, action_row(app, "status", "Inspect", "dialog-information-symbolic"));
    group_add(group, action_row(app, "recovery", "Read", "help-browser-symbolic"));
    group = group_new(page, "Restore all managed protections", "This can reduce protection. If a step fails, earlier changes may remain in effect.");
    group_add(group, control_row("Original system settings", "Excludes GNOME preferences, Ubuntu updates and AppArmor.",
        profile_button(app, "Restore all…", PROFILE_RESTORE, NULL, NULL)));
}

static void navigation_activated(GtkListBox *list, GtkListBoxRow *row, gpointer data)
{
    (void)list;
    (void)row;
    App *app = data;
    if (adw_overlay_split_view_get_collapsed(app->split))
        adw_overlay_split_view_set_show_sidebar(app->split, FALSE);
}

static void navigation_selected(GtkListBox *list, GtkListBoxRow *row, gpointer data)
{
    if (row == NULL) return;
    App *app = data;
    const char *page = g_object_get_data(G_OBJECT(row), "page-name");
    /* Focusing the current row when opening the drawer can reselect it. */
    gboolean changed = g_strcmp0(gtk_stack_get_visible_child_name(app->pages), page) != 0;
    if (changed && g_strcmp0(gtk_stack_get_visible_child_name(app->pages), "protections") == 0 &&
        gtk_widget_get_visible(app->profile_editor)) {
        if (confirm_leave(app, page)) {
            select_page(app, "protections");
            return;
        }
        show_editor(app, FALSE);
    }
    gtk_stack_set_visible_child_name(app->pages, page);
    GtkStackPage *current = gtk_stack_get_page(app->pages, gtk_stack_get_visible_child(app->pages));
    adw_window_title_set_title(app->page_title, gtk_stack_page_get_title(current));
    if (changed) navigation_activated(list, row, app);
    if (g_str_equal(page, "monitoring")) read_desktop_preference(app);
    if (app->auth_required && administrator_ready(app)) {
        if (g_str_equal(page, "office")) ensure_private_refresh(app, ACCESS_INSPECTION | CONNECTIONS_INSPECTION);
        else if (g_str_equal(page, "privacy")) ensure_private_refresh(app, CONNECTIONS_INSPECTION);
        else if (changed && g_str_equal(page, "usb")) request_usb_saved(app);
        else if (changed && g_str_equal(page, "recovery")) {
            app->private_refresh |= ACTIVITY_INSPECTION;
            update_actions(app);
        }
    }
}

static GtkWidget *icon_button(const char *icon, const char *label, GCallback clicked, App *app)
{
    GtkWidget *button = gtk_button_new_from_icon_name(icon);
    gtk_widget_set_tooltip_text(button, label);
    gtk_accessible_update_property(GTK_ACCESSIBLE(button), GTK_ACCESSIBLE_PROPERTY_LABEL, label, -1);
    g_signal_connect(button, "clicked", clicked, app);
    return button;
}

static GtkWidget *sidebar_action(const char *label, const char *icon, GCallback clicked, App *app)
{
    GtkWidget *button = gtk_button_new();
    GtkWidget *content = adw_button_content_new();
    adw_button_content_set_icon_name(ADW_BUTTON_CONTENT(content), icon);
    adw_button_content_set_label(ADW_BUTTON_CONTENT(content), label);
    gtk_widget_set_halign(content, GTK_ALIGN_START);
    gtk_button_set_child(GTK_BUTTON(button), content);
    gtk_widget_add_css_class(button, "flat");
    g_signal_connect(button, "clicked", clicked, app);
    return button;
}

static void toggle_sidebar(GtkButton *button, gpointer data)
{
    (void)button;
    App *app = data;
    gboolean open = !adw_overlay_split_view_get_show_sidebar(app->split);
    adw_overlay_split_view_set_show_sidebar(app->split, open);
    if (open) gtk_widget_grab_focus(GTK_WIDGET(gtk_list_box_get_selected_row(app->navigation)));
}

static gboolean window_key(GtkEventControllerKey *controller, guint key, guint code,
                           GdkModifierType state, gpointer data)
{
    (void)controller;
    (void)code;
    App *app = data;
    if (!administrator_ready(app) || app->shutting_down) return FALSE;
    state &= gtk_accelerator_get_default_mod_mask();
    if (key == GDK_KEY_F9 && !state) toggle_sidebar(NULL, app);
    else if (key == GDK_KEY_l && state == GDK_CONTROL_MASK) unlock_clicked(app->unlock, app);
    else if (key == GDK_KEY_r && state == GDK_CONTROL_MASK &&
             gtk_widget_is_sensitive(GTK_WIDGET(app->access_inspect))) refresh_clicked(app->access_inspect, app);
    else return FALSE;
    return TRUE;
}

static GtkWidget *build_sidebar(App *app)
{
    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_widget_add_css_class(scroll, "shield-sidebar");
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_widget_set_margin_top(box, 12);
    gtk_widget_set_margin_bottom(box, 12);
    gtk_widget_set_margin_start(box, 12);
    gtk_widget_set_margin_end(box, 12);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), box);
    GtkWidget *brand = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
    gtk_widget_set_margin_start(brand, 9);
    gtk_widget_set_margin_bottom(brand, 12);
    gtk_widget_set_margin_top(brand, 6);
    gtk_box_append(GTK_BOX(brand), brand_widget(app, 40, 46));
    GtkWidget *brand_title = text_label("OctoShield", "title-3");
    gtk_label_set_wrap(GTK_LABEL(brand_title), FALSE);
    gtk_box_append(GTK_BOX(brand), brand_title);
    gtk_box_append(GTK_BOX(box), brand);
    GtkWidget *list = gtk_list_box_new();
    app->navigation = GTK_LIST_BOX(list);
    gtk_widget_add_css_class(list, "navigation-sidebar");
    gtk_list_box_set_selection_mode(app->navigation, GTK_SELECTION_SINGLE);
    static const char *const destinations[][2] = {
        {"overview", "view-grid-symbolic"}, {"protections", "security-high-symbolic"},
        {"usb", "drive-removable-media-symbolic"}, {"office", "network-workgroup-symbolic"},
        {"privacy", "network-wireless-symbolic"}, {"diagnostics", "dialog-information-symbolic"},
        {"monitoring", "network-transmit-receive-symbolic"}, {"recovery", "edit-undo-symbolic"}
    };
    for (gsize i = 0; i < G_N_ELEMENTS(destinations); i++) {
        const char *name = destinations[i][0];
        GtkStackPage *page = gtk_stack_get_page(app->pages, gtk_stack_get_child_by_name(app->pages, name));
        GtkWidget *row = gtk_list_box_row_new();
        GtkWidget *content = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
        gtk_box_append(GTK_BOX(content), gtk_image_new_from_icon_name(destinations[i][1]));
        GtkWidget *title = text_label(gtk_stack_page_get_title(page), NULL);
        gtk_label_set_wrap_mode(GTK_LABEL(title), PANGO_WRAP_WORD);
        gtk_box_append(GTK_BOX(content), title);
        gtk_list_box_row_set_child(GTK_LIST_BOX_ROW(row), content);
        g_object_set_data(G_OBJECT(row), "page-name", (gpointer)name);
        gtk_list_box_append(app->navigation, row);
    }
    g_signal_connect(list, "row-selected", G_CALLBACK(navigation_selected), app);
    g_signal_connect(list, "row-activated", G_CALLBACK(navigation_activated), app);
    gtk_box_append(GTK_BOX(box), list);
    GtkWidget *about = sidebar_action("About OctoShield", "help-about-symbolic", G_CALLBACK(about_clicked), app);
    gtk_widget_set_vexpand(about, TRUE);
    gtk_widget_set_valign(about, GTK_ALIGN_END);
    gtk_box_append(GTK_BOX(box), about);
    gtk_box_append(GTK_BOX(box), gtk_separator_new(GTK_ORIENTATION_HORIZONTAL));
    app->unlock = GTK_BUTTON(sidebar_action("Lock", "changes-prevent-symbolic", G_CALLBACK(unlock_clicked), app));
    gtk_widget_set_tooltip_text(GTK_WIDGET(app->unlock), "End administrator access (Ctrl+L)");
    gtk_box_append(GTK_BOX(box), GTK_WIDGET(app->unlock));
    select_page(app, "overview");
    return scroll;
}

/* Keep operation output in this unlocked window only. The clipboard report
 * is built from fixed categories, never from a command, label or log. */
static gchar *diagnostic_report(Operation *operation, int outcome)
{
    const char *area = operation->firewall_change || operation->inspection == ACCESS_INSPECTION ? "Firewall" :
                       operation->connection_change || operation->inspection == CONNECTIONS_INSPECTION ? "Connections" :
                       operation->profile_target != NULL ? "Profile" :
                       operation->inspection == DIAGNOSTICS_INSPECTION ? "Diagnostics" :
                       operation->session_operation ? "System" : "Desktop";
    const char *state = operation->protocol_failed ? "Invalid helper response" :
                        !operation->done_seen ? "No completion record" :
                        outcome == 3 ? "Declined" : outcome == 4 ? "Partially applied" :
                        outcome == 5 ? "Verification incomplete" : outcome == 6 ? "Stopped before changes" :
                        operation->reported_success && operation->exit_success && operation->data_output != NULL &&
                        !operation->data_seen ? "Invalid inspection result" :
                        operation->reported_success && operation->exit_success ? "Completed" : "Failed";
    return g_strdup_printf("OctoShield %s\nArea: %s\nOperation: %s\nResult: %s\nExit code: %d\n"
                           "GTK %u.%u.%u · libadwaita %u.%u.%u\n"
                           "Private identifiers, paths, arguments and logs omitted.",
                           OCTOSHIELD_VERSION, area, operation->changes ? "Change" : "Inspection", state,
                           operation->exit_code, gtk_get_major_version(), gtk_get_minor_version(), gtk_get_micro_version(),
                           adw_get_major_version(), adw_get_minor_version(), adw_get_micro_version());
}

static void copy_clicked(GtkButton *button, gpointer data)
{
    App *app = data;
    if (!administrator_ready(app) || app->diagnostic == NULL) return;
    gdk_clipboard_set_text(gtk_widget_get_clipboard(GTK_WIDGET(button)), app->diagnostic);
    gtk_button_set_label(button, "Redacted report copied");
}

static void close_result(App *app)
{
    if (app->result_window == NULL) return;
    GtkWindow *window = app->result_window;
    g_object_remove_weak_pointer(G_OBJECT(window), (gpointer *)&app->result_window);
    app->result_window = NULL;
    gtk_window_destroy(window);
}

static void result_clicked(GtkButton *button, gpointer data)
{
    (void)button;
    App *app = data;
    if (!administrator_ready(app) || !app->result_title || app->shutting_down) return;
    if (app->result_window != NULL) {
        gtk_window_present(app->result_window);
        return;
    }
    GtkWindow *window = GTK_WINDOW(adw_window_new());
    app->result_window = window;
    g_object_add_weak_pointer(G_OBJECT(window), (gpointer *)&app->result_window);
    gtk_window_set_transient_for(window, app->window);
    gtk_window_set_destroy_with_parent(window, TRUE);
    gtk_window_set_modal(window, TRUE);
    gtk_window_set_title(window, app->result_title);
    gtk_window_set_default_size(window, 570, app->result_failed ? 350 : 410);
    gtk_widget_add_css_class(GTK_WIDGET(window), "shield-dialog");
    GtkWidget *layout = adw_toolbar_view_new();
    GtkWidget *bar = adw_header_bar_new();
    adw_header_bar_set_title_widget(ADW_HEADER_BAR(bar), adw_window_title_new(app->result_title, NULL));
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(layout), bar);
    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    GtkWidget *body = gtk_box_new(GTK_ORIENTATION_VERTICAL, 14);
    gtk_widget_set_margin_top(body, 14);
    gtk_widget_set_margin_bottom(body, 20);
    gtk_widget_set_margin_start(body, 20);
    gtk_widget_set_margin_end(body, 20);
    GtkTextIter start, end;
    gtk_text_buffer_get_bounds(app->log, &start, &end);
    g_autofree gchar *text = gtk_text_buffer_get_text(app->log, &start, &end, FALSE);
    GtkWidget *details = plain_text_scroller(text);
    if (app->result_failed) {
        GtkWidget *heading = text_label(gtk_label_get_text(app->activity), "title-3");
        gtk_box_append(GTK_BOX(body), heading);
        gtk_box_append(GTK_BOX(body), text_label(app->result_summary, NULL));
        GtkWidget *expander = gtk_expander_new("Technical details");
        gtk_expander_set_child(GTK_EXPANDER(expander), details);
        gtk_box_append(GTK_BOX(body), expander);
    } else {
        gtk_widget_set_vexpand(details, TRUE);
        gtk_box_append(GTK_BOX(body), details);
    }
    GtkWidget *copy = gtk_button_new_with_label("Copy diagnostic report");
    gtk_widget_set_tooltip_text(copy, "Only versions, operation category, outcome and exit code are copied");
    gtk_widget_set_halign(copy, GTK_ALIGN_START);
    g_signal_connect(copy, "clicked", G_CALLBACK(copy_clicked), app);
    gtk_box_append(GTK_BOX(body), copy);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), body);
    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(layout), scroll);
    adw_window_set_content(ADW_WINDOW(window), layout);
    gtk_window_present(window);
}

static void end_progress(App *app)
{
    g_clear_handle_id(&app->progress_timer, g_source_remove);
    if (app->progress == NULL) return;
    gtk_spinner_stop(app->spinner);
    gtk_widget_set_visible(app->progress, FALSE);
}

static void clear_activity(App *app)
{
    end_progress(app);
    close_result(app);
    if (app->activity_button != NULL) gtk_widget_set_visible(app->activity_button, FALSE);
    if (app->log != NULL) gtk_text_buffer_set_text(app->log, "", 0);
    if (app->activity != NULL) gtk_label_set_text(app->activity, "");
    g_clear_pointer(&app->result_title, g_free);
    g_clear_pointer(&app->result_summary, g_free);
    g_clear_pointer(&app->diagnostic, g_free);
    app->result_failed = FALSE;
}

static gboolean show_progress(gpointer data)
{
    App *app = data;
    app->progress_timer = 0;
    Operation *op = app->operation;
    if (op == NULL || op->revoked || op->automatic || op->waiting_confirmation || app->shutting_down)
        return G_SOURCE_REMOVE;
    g_autofree gchar *name = g_strdup_printf("%s…", op->title);
    gtk_label_set_text(app->activity, name);
    gtk_spinner_start(app->spinner);
    gtk_widget_set_visible(app->progress, TRUE);
    return G_SOURCE_REMOVE;
}

static GtkWidget *build_activity(App *app)
{
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
    app->progress = row;
    gtk_widget_add_css_class(row, "shield-progress");
    gtk_widget_set_halign(row, GTK_ALIGN_CENTER);
    gtk_widget_set_valign(row, GTK_ALIGN_END);
    gtk_widget_set_margin_bottom(row, 18);
    app->spinner = GTK_SPINNER(gtk_spinner_new());
    app->activity = GTK_LABEL(text_label("", "heading"));
    gtk_box_append(GTK_BOX(row), GTK_WIDGET(app->spinner));
    gtk_box_append(GTK_BOX(row), GTK_WIDGET(app->activity));
    app->log = gtk_text_buffer_new(NULL);
    gtk_text_buffer_set_enable_undo(app->log, FALSE);
    g_object_set_data_full(G_OBJECT(row), "activity-log", app->log, g_object_unref);
    gtk_widget_set_visible(row, FALSE);
    return row;
}

static gboolean window_close_requested(GtkWindow *window, gpointer data)
{
    (void)window;
    App *app = data;
    if (!app->shutting_down && app->operation == NULL && confirm_leave(app, "close")) return TRUE;
    app->shutting_down = TRUE;
    login_invalidate(app);
    if (app->login_bus != NULL) {
        g_dbus_connection_signal_unsubscribe(app->login_bus, app->sleep_watch);
        g_dbus_connection_signal_unsubscribe(app->login_bus, app->logout_watch);
        g_clear_object(&app->login_bus);
    }
    session_revoke(app, "Closing the administrator session…");
    if (app->operation != NULL) {
        /* An authorized helper must be drained even when the user closes. */
        gtk_widget_set_visible(GTK_WIDGET(app->window), FALSE);
        return TRUE;
    }
    return FALSE;
}

static gboolean smoke_finished(gpointer data)
{
    App *app = data;
    gtk_window_close(app->window);
    return G_SOURCE_REMOVE;
}

static void refresh_session_services(void)
{
    /* Reload an already-running notifier after package upgrade. try-restart
     * preserves a user's choice to leave notifications disabled. The fixed
     * user-service invocation cannot request system privileges. */
    const char *const command[] = {"/usr/bin/systemctl", "--user", "try-restart", "octoshield-notify.service", NULL};
    GSubprocess *process = g_subprocess_newv(command, G_SUBPROCESS_FLAGS_STDOUT_SILENCE | G_SUBPROCESS_FLAGS_STDERR_SILENCE, NULL);
    if (process != NULL) g_subprocess_wait_async(process, NULL, accounts_waited, NULL);
    /* A package upgrade must not require logging out before USB dialogs work.
     * The agent enforces the user's automatic-prompts preference itself. */
    const char *const usb_command[] = {"/usr/bin/systemctl", "--user", "start", "octoshield-usb-agent.service", NULL};
    process = g_subprocess_newv(usb_command, G_SUBPROCESS_FLAGS_STDOUT_SILENCE | G_SUBPROCESS_FLAGS_STDERR_SILENCE, NULL);
    if (process != NULL) g_subprocess_wait_async(process, NULL, accounts_waited, NULL);
}

static void activate(GApplication *application, gpointer data)
{
    App *app = data;
    if (app->shutting_down) return;
    if (app->window != NULL) {
        gtk_window_present(app->window);
        refresh_status(app);
        maybe_prompt_usb(app);
        return;
    }
    app->window = GTK_WINDOW(adw_application_window_new(GTK_APPLICATION(application)));
    gtk_window_set_title(app->window, "OctoShield");
    gtk_window_set_default_size(app->window, 1100, 736);
    gtk_widget_set_size_request(GTK_WIDGET(app->window), 360, 360);
    gtk_widget_add_css_class(GTK_WIDGET(app->window), "shield-window");
    g_signal_connect(app->window, "close-request", G_CALLBACK(window_close_requested), app);
    app->operation_widgets = g_ptr_array_new();
    app->status_rows = g_ptr_array_new_with_free_func(g_free);
    app->profile_selectors = g_ptr_array_new();
    app->profile_ids = g_ptr_array_new_with_free_func(g_free);
    app->usb_inventory_rows = g_ptr_array_new_with_free_func(usb_device_free);
    app->usb_requested = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    app->setting_choices = g_hash_table_new(g_str_hash, g_str_equal);
    app->usb_automatic = usb_automatic_preference();
    reset_profile_defaults(app);
    app->brand_pictures = g_ptr_array_new();
    app->style_manager = adw_style_manager_get_default();
    adw_style_manager_set_color_scheme(app->style_manager, ADW_COLOR_SCHEME_DEFAULT);
    app->style = gtk_css_provider_new();
    branding_changed(app->style_manager, NULL, app);
    gtk_style_context_add_provider_for_display(gtk_widget_get_display(GTK_WIDGET(app->window)),
        GTK_STYLE_PROVIDER(app->style), GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    app->theme_handler = g_signal_connect(app->style_manager, "notify::dark", G_CALLBACK(branding_changed), app);
    app->contrast_handler = g_signal_connect(app->style_manager, "notify::high-contrast", G_CALLBACK(branding_changed), app);
    app->pages = GTK_STACK(gtk_stack_new());
    gtk_stack_set_transition_type(app->pages, GTK_STACK_TRANSITION_TYPE_CROSSFADE);
    gtk_stack_set_transition_duration(app->pages, 130);
    gtk_widget_set_vexpand(GTK_WIDGET(app->pages), TRUE);
    gtk_widget_set_hexpand(GTK_WIDGET(app->pages), TRUE);
    app->toasts = ADW_TOAST_OVERLAY(adw_toast_overlay_new());
    app->split = ADW_OVERLAY_SPLIT_VIEW(adw_overlay_split_view_new());
    adw_overlay_split_view_set_min_sidebar_width(app->split, 216);
    adw_overlay_split_view_set_max_sidebar_width(app->split, 230);
    AdwBreakpoint *compact = adw_breakpoint_new(adw_breakpoint_condition_parse("max-width: 980sp"));
    adw_breakpoint_add_setters(compact, G_OBJECT(app->split), "collapsed", TRUE, NULL);
    adw_application_window_add_breakpoint(ADW_APPLICATION_WINDOW(app->window), compact);
    GtkWidget *main = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    GtkWidget *header = adw_header_bar_new();
    gtk_widget_add_css_class(header, "shield-header");
    app->page_title = ADW_WINDOW_TITLE(adw_window_title_new("Overview", NULL));
    adw_header_bar_set_title_widget(ADW_HEADER_BAR(header), GTK_WIDGET(app->page_title));
    GtkWidget *sidebar = icon_button("sidebar-show-symbolic", "Toggle sidebar (F9)", G_CALLBACK(toggle_sidebar), app);
    adw_header_bar_pack_start(ADW_HEADER_BAR(header), sidebar);
    app->access_inspect = GTK_BUTTON(icon_button("view-refresh-symbolic", "Refresh (Ctrl+R)", G_CALLBACK(refresh_clicked), app));
    g_ptr_array_add(app->operation_widgets, app->access_inspect);
    adw_header_bar_pack_end(ADW_HEADER_BAR(header), GTK_WIDGET(app->access_inspect));
    app->activity_button = icon_button("document-open-recent-symbolic", "View latest result", G_CALLBACK(result_clicked), app);
    gtk_widget_set_visible(app->activity_button, FALSE);
    adw_header_bar_pack_end(ADW_HEADER_BAR(header), app->activity_button);
    gtk_box_append(GTK_BOX(main), header);
    GtkWidget *overlay = gtk_overlay_new();
    gtk_widget_set_vexpand(overlay, TRUE);
    gtk_overlay_set_child(GTK_OVERLAY(overlay), GTK_WIDGET(app->pages));
    gtk_overlay_add_overlay(GTK_OVERLAY(overlay), build_activity(app));
    gtk_box_append(GTK_BOX(main), overlay);
    build_overview(app);
    build_protections(app);
    build_usb(app);
    build_office(app);
    build_privacy(app);
    build_diagnostics(app);
    build_updates(app);
    build_monitoring(app);
    build_recovery(app);
    adw_overlay_split_view_set_sidebar(app->split, build_sidebar(app));
    adw_overlay_split_view_set_content(app->split, main);
    GtkEventController *keys = gtk_event_controller_key_new();
    g_signal_connect(keys, "key-pressed", G_CALLBACK(window_key), app);
    gtk_widget_add_controller(GTK_WIDGET(app->window), keys);
    app->access_pages = GTK_STACK(gtk_stack_new());
    gtk_stack_add_named(app->access_pages, GTK_WIDGET(app->split), "application");
    GtkWidget *gate = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    GtkWidget *locked_header = adw_header_bar_new();
    gtk_widget_add_css_class(locked_header, "flat");
    gtk_box_append(GTK_BOX(gate), locked_header);
    gtk_widget_add_css_class(gate, "shield-gate");
    GtkWidget *viewport = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(viewport), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_widget_set_vexpand(viewport, TRUE);
    GtkWidget *locked = gtk_box_new(GTK_ORIENTATION_VERTICAL, 16);
    gtk_widget_set_halign(locked, GTK_ALIGN_CENTER);
    gtk_widget_set_valign(locked, GTK_ALIGN_CENTER);
    gtk_widget_set_margin_start(locked, 24);
    gtk_widget_set_margin_end(locked, 24);
    gtk_box_append(GTK_BOX(locked), brand_widget(app, 80, 92));
    GtkWidget *heading = text_label("Unlock OctoShield", "title-1");
    gtk_widget_set_halign(heading, GTK_ALIGN_CENTER);
    gtk_box_append(GTK_BOX(locked), heading);
    app->access_status = GTK_LABEL(text_label("Use your administrator account to manage protection in this window.", NULL));
    gtk_label_set_max_width_chars(app->access_status, 50);
    gtk_label_set_justify(app->access_status, GTK_JUSTIFY_CENTER);
    gtk_label_set_xalign(app->access_status, .5);
    gtk_box_append(GTK_BOX(locked), GTK_WIDGET(app->access_status));
    app->unlock_primary = GTK_BUTTON(gtk_button_new_with_label("Unlock"));
    gtk_widget_set_halign(GTK_WIDGET(app->unlock_primary), GTK_ALIGN_CENTER);
    gtk_widget_add_css_class(GTK_WIDGET(app->unlock_primary), "suggested-action");
    g_signal_connect(app->unlock_primary, "clicked", G_CALLBACK(unlock_clicked), app);
    gtk_box_append(GTK_BOX(locked), GTK_WIDGET(app->unlock_primary));
    GtkWidget *hint = text_label("Locking or closing the app keeps your protections in place.", "dim-label");
    gtk_label_set_justify(GTK_LABEL(hint), GTK_JUSTIFY_CENTER);
    gtk_label_set_xalign(GTK_LABEL(hint), .5);
    gtk_box_append(GTK_BOX(locked), hint);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(viewport), locked);
    gtk_box_append(GTK_BOX(gate), viewport);
    gtk_stack_add_named(app->access_pages, gate, "locked");
    adw_toast_overlay_set_child(app->toasts, GTK_WIDGET(app->access_pages));
    adw_application_window_set_content(ADW_APPLICATION_WINDOW(app->window), GTK_WIDGET(app->toasts));
    update_actions(app);
    refresh_status(app);
    app->refresh_timer = g_timeout_add_seconds(2, refresh_status, app);
    gtk_window_present(app->window);
    if (app->refresh_session_service && !app->smoke_test)
        refresh_session_services();
    if (app->auth_required && !app->smoke_test) {
        login_check(app);
    }
    if (app->smoke_test)
        g_timeout_add(700, smoke_finished, app);
}

static const char *notification_topic(int argc, char **argv)
{
    static const char *const topics[] = {"firewall","usb","network","services","monitor","updates","apparmor","containers"};
    if ((argc != 3 && argc != 4) || !g_str_equal(argv[1], "--review")) return NULL;
    if (argc == 4) {
        gboolean firewall = g_str_equal(argv[2], "firewall");
        if (!firewall && !g_str_equal(argv[2], "containers")) return NULL;
        /* At most one token per firewall rule, or one published service. */
        const char *token = argv[3];
        for (guint count = 1; ; count++, token += 65) {
            if (count > (firewall ? 256U : 1U) || strspn(token, "0123456789abcdef") != 64) return NULL;
            if (!token[64]) break;
            if (token[64] != ',') return NULL;
        }
    }
    for (guint i = 0; i < G_N_ELEMENTS(topics); i++)
        if (g_str_equal(argv[2], topics[i])) return topics[i];
    return NULL;
}

/* Alerts can request only an existing read-only review after normal unlock. */
static void review_notification(App *app)
{
    const char *topic = app->alert_topic;
    if (!topic || !administrator_ready(app) || app->shutting_down || app->operation || app->preview || app->usb_prompt) return;
    app->alert_topic = NULL;
    if (g_str_equal(topic, "containers")) {
        inspect_diagnostics(app, topic, 0, app->alert_targets ? app->alert_targets[0] : NULL);
        g_clear_pointer(&app->alert_targets, g_strfreev);
        return;
    }
    for (guint i = 0; i < app->status_rows->len; i++) {
        StatusRow *row = g_ptr_array_index(app->status_rows, i);
        if (!g_str_equal(row->section, "controls") || !g_str_equal(row->key, topic)) continue;
        if (row->review) review_status_clicked(row->review, app);
        else {
            select_page(app, "protections");
            if (!gtk_widget_is_ancestor(GTK_WIDGET(row->row), gtk_stack_get_visible_child(app->pages))) continue;
            gtk_widget_grab_focus(GTK_WIDGET(row->row));
        }
        return;
    }
}

static int application_command_line(GApplication *application, GApplicationCommandLine *command, gpointer data)
{
    App *app = data;
    int argc = 0;
    g_auto(GStrv) argv = g_application_command_line_get_arguments(command, &argc);
    const char *topic = notification_topic(argc, argv);
    if (!topic && argc != 1 && !(argc == 2 && g_str_equal(argv[1], "--usb-review"))) return 2;
    if (app->window == NULL) app->usb_review_launch = argc == 2;
    g_application_activate(application);
    if (topic && !app->shutting_down) {
        app->alert_topic = topic;
        g_clear_pointer(&app->alert_targets, g_strfreev);
        if (argc == 4) app->alert_targets = g_strsplit(argv[3], ",", -1);
        review_notification(app);
    } else if (argc == 2 && !app->shutting_down && app->usb_automatic) {
        g_autofree gchar *path = g_build_filename(g_get_user_runtime_dir(), "octoshield", "usb-prompts", "pending.json", NULL);
        usb_requested_keys(app, path);
        maybe_prompt_usb(app);
    }
    return 0;
}

int main(int argc, char **argv)
{
    gboolean smoke_test = FALSE;
    if (argc == 2 && g_str_equal(argv[1], "--version")) {
        g_print("OctoShield %s\n", OCTOSHIELD_VERSION);
        return 0;
    }
    if (argc == 2 && g_str_equal(argv[1], "--help")) {
        g_print("Usage: octoshield-gtk [--version | --usb-review | --review TOPIC [TOKEN] | --smoke-test]\n\nOpen OctoShield in your normal GNOME user session.\n--smoke-test opens a read-only window briefly for display tests.\n");
        return 0;
    }
    if (argc == 2 && g_str_equal(argv[1], "--smoke-test")) {
        smoke_test = TRUE;
        argc = 1;
    } else if (argc != 1 && !(argc == 2 && g_str_equal(argv[1], "--usb-review")) && !notification_topic(argc, argv)) {
        g_printerr("Unknown argument. Run octoshield-gtk --help.\n");
        return 2;
    }
    if (geteuid() == 0) {
        g_printerr("Run OctoShield as your normal GNOME user, without sudo. Administrator authentication unlocks this application session.\n");
        return 1;
    }
    if (g_getenv("SSH_CONNECTION") != NULL || g_getenv("SSH_TTY") != NULL) {
        g_printerr("Run OctoShield from your local GNOME session, not through SSH.\n");
        return 1;
    }
    /* A helper may exit between a prompt and the asynchronous response write.
     * Let GIO report EPIPE instead of terminating the desktop application. */
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
        g_printerr("Unable to initialize safe helper communication.\n");
        return 1;
    }
    App app = {0};
    app.smoke_test = smoke_test;
    app.auth_required = !smoke_test;
    app.refresh_session_service = TRUE;
    app.application = adw_application_new(OCTOSHIELD_APPLICATION_ID, smoke_test ? G_APPLICATION_NON_UNIQUE : G_APPLICATION_HANDLES_COMMAND_LINE);
    g_signal_connect(app.application, "activate", G_CALLBACK(activate), &app);
    if (!smoke_test) g_signal_connect(app.application, "command-line", G_CALLBACK(application_command_line), &app);
    int result = g_application_run(G_APPLICATION(app.application), argc, argv);
    if (app.session != NULL) g_output_stream_close(app.session->input, NULL, NULL);
    g_clear_object(&app.login_session);
    g_strfreev(app.alert_targets);
    branding_clear(&app);
    if (app.operation_widgets != NULL)
        g_ptr_array_unref(app.operation_widgets);
    g_object_unref(app.application);
    return result;
}
