/* SPDX-License-Identifier: Apache-2.0 */
/* Deterministic tests for the actual GTK controller's asynchronous boundaries.
 * No backend, polkit helper, native security command, or child process is run. */
#define main octoshield_application_entry_for_test
#include "../../src/ui/octoshield-gtk.c"
#undef main

typedef struct {
    App app;
    Operation operation;
} Fixture;

static void fixture_setup(Fixture *fixture, gconstpointer data)
{
    (void)data;
    App *app = &fixture->app;
    Operation *operation = &fixture->operation;
    app->window = GTK_WINDOW(gtk_window_new());
    app->operation_widgets = g_ptr_array_new();
    app->toasts = ADW_TOAST_OVERLAY(adw_toast_overlay_new());
    adw_toast_overlay_set_child(app->toasts, build_activity(app));
    gtk_window_set_child(app->window, GTK_WIDGET(app->toasts));
    operation->app = app;
    operation->title = g_strdup("Synthetic operation");
    operation->review = g_string_new(NULL);
    operation->answers = g_memory_output_stream_new_resizable();
    operation->out = (Reader){operation, NULL, g_byte_array_new(), TRUE, FALSE, FALSE};
    operation->err = (Reader){operation, NULL, g_byte_array_new(), FALSE, FALSE, FALSE};
    app->operation = operation;
}

static void wait_for_answer(Fixture *fixture)
{
    gint64 deadline = g_get_monotonic_time() + 5 * G_TIME_SPAN_SECOND;
    while (fixture->operation.answer_pending && g_get_monotonic_time() < deadline) {
        g_main_context_iteration(NULL, FALSE);
        g_usleep(1000);
    }
    g_assert_false(fixture->operation.answer_pending);
}

static void fixture_teardown(Fixture *fixture, gconstpointer data)
{
    (void)data;
    App *app = &fixture->app;
    Operation *operation = &fixture->operation;
    wait_for_answer(fixture);
    operation->waiting_confirmation = FALSE;
    if (app->confirmation != NULL) {
        GtkWindow *dialog = GTK_WINDOW(app->confirmation);
        app->confirmation = NULL;
        gtk_window_destroy(dialog);
    }
    close_answers(operation);
    app->operation = NULL;
    g_object_unref(operation->answers);
    g_byte_array_unref(operation->out.line);
    g_byte_array_unref(operation->err.line);
    g_string_free(operation->review, TRUE);
    g_free(operation->title);
    octoshield_event_clear(&operation->deferred);
    g_free(operation->answer);
    clear_activity(app);
    gtk_window_destroy(app->window);
    g_ptr_array_unref(app->operation_widgets);
}

static void receive(Fixture *fixture, const char *line)
{
    Reader *reader = &fixture->operation.out;
    g_byte_array_set_size(reader->line, 0);
    g_byte_array_append(reader->line, (const guint8 *)line, strlen(line));
    handle_line(reader);
    g_byte_array_set_size(reader->line, 0);
}

static void queue_answer_without_dispatching_callback(Fixture *fixture)
{
    Operation *operation = &fixture->operation;
    operation->last_prompt_id = 1;
    operation->current_prompt_id = 1;
    operation->answer = g_strdup("1 yes\n");
    operation->answer_pending = TRUE;
    g_output_stream_write_all_async(operation->answers, operation->answer,
                                   strlen(operation->answer), G_PRIORITY_DEFAULT,
                                   NULL, answer_written, operation);
    g_assert_true(operation->answer_pending);
}

static void test_next_confirmation_before_write_callback(Fixture *fixture,
                                                         gconstpointer data)
{
    (void)data;
    queue_answer_without_dispatching_callback(fixture);
    receive(fixture, "{\"type\":\"log\",\"text\":\"Exact second review\"}");
    receive(fixture, "{\"type\":\"confirm\",\"id\":2,\"code\":\"usb_include\",\"text\":\"Second decision?\"}");
    g_assert_false(fixture->operation.protocol_failed);
    g_assert_cmpstr(fixture->operation.deferred.text, ==, "Second decision?");
    g_assert_null(fixture->app.confirmation);
    wait_for_answer(fixture);
    g_assert_null(fixture->operation.deferred.text);
    g_assert_nonnull(fixture->app.confirmation);
    g_assert_cmpstr(adw_message_dialog_get_response_label(fixture->app.confirmation, "accept"), ==, "Include");
    g_assert_cmpstr(adw_message_dialog_get_response_label(fixture->app.confirmation, "decline"), ==, "Skip");
    g_assert_cmpuint(fixture->operation.current_prompt_id, ==, 2);
    g_assert_false(fixture->operation.protocol_failed);
}

static void test_result_metadata(Fixture *fixture, gconstpointer data)
{
    (void)data;
    Operation *op = &fixture->operation;
    /* A collector toggle saves its assigned profile without opening the editor. */
    g_assert_null(op->control);
    receive(fixture, "{\"type\":\"log\",\"text\":\"OctoShield: Saved profile synthetic.\"}");
    receive(fixture, "{\"type\":\"log\",\"text\":\"ERROR: device label\"}");
    g_assert_false(op->preferences_saved);
    receive(fixture, "{\"type\":\"log\",\"text\":\"Recorded\",\"code\":\"profile_saved\"}");
    receive(fixture, "{\"type\":\"log\",\"text\":\"Apply failed\",\"code\":\"error\"}");
    receive(fixture, "{\"type\":\"log\",\"text\":\"Firewall\",\"code\":\"failed_monitor\"}");
    g_assert_true(op->control == find_control("monitor"));
    g_assert_false(op->profile_switch);
    receive(fixture, "{\"type\":\"done\",\"success\":false,\"change_started\":true}");
    g_assert_true(op->preferences_saved);
    g_assert_nonnull(strstr(op->review->str, "Apply failed"));
    g_assert_true(op->done_seen);
    g_assert_false(op->reported_success);
}

static void test_done_before_write_callback(Fixture *fixture, gconstpointer data)
{
    (void)data;
    queue_answer_without_dispatching_callback(fixture);
    receive(fixture, "{\"type\":\"done\",\"success\":true}");
    g_assert_true(fixture->operation.done_seen);
    g_assert_true(fixture->operation.reported_success);
    g_assert_false(fixture->operation.protocol_failed);
    wait_for_answer(fixture);
    g_assert_false(fixture->operation.protocol_failed);
}

static void test_confirmation_contains_exact_review(Fixture *fixture,
                                                   gconstpointer data)
{
    (void)data;
    receive(fixture, "{\"type\":\"log\",\"text\":\"7: Keyboard hash abc123 via-port 1-1 <b>literal</b>\"}");
    receive(fixture, "{\"type\":\"confirm\",\"id\":1,\"text\":\"Authorize the reviewed device?\"}");
    AdwMessageDialog *dialog = fixture->app.confirmation;
    g_assert_nonnull(dialog);
    g_assert_cmpstr(adw_message_dialog_get_default_response(dialog), ==, "decline");
    g_assert_cmpstr(adw_message_dialog_get_close_response(dialog), ==, "decline");
    GtkWidget *scroll = adw_message_dialog_get_extra_child(dialog);
    g_assert_true(GTK_IS_SCROLLED_WINDOW(scroll));
    GtkWidget *view = gtk_scrolled_window_get_child(GTK_SCROLLED_WINDOW(scroll));
    g_assert_true(GTK_IS_TEXT_VIEW(view));
    GtkTextBuffer *buffer = gtk_text_view_get_buffer(GTK_TEXT_VIEW(view));
    GtkTextIter start;
    GtkTextIter end;
    gtk_text_buffer_get_bounds(buffer, &start, &end);
    g_autofree gchar *text = gtk_text_buffer_get_text(buffer, &start, &end, FALSE);
    g_assert_nonnull(strstr(text, "7: Keyboard hash abc123 via-port 1-1 <b>literal</b>"));
    g_assert_nonnull(strstr(text, "Authorize the reviewed device?"));
    g_assert_false(gtk_text_view_get_editable(GTK_TEXT_VIEW(view)));
}

static void test_stale_confirmation_denied(Fixture *fixture, gconstpointer data)
{
    (void)data;
    fixture->operation.last_prompt_id = 2;
    receive(fixture, "{\"type\":\"confirm\",\"id\":2,\"text\":\"Stale decision\"}");
    g_assert_true(fixture->operation.protocol_failed);
    g_assert_true(fixture->operation.input_closed);
    g_assert_false(fixture->operation.waiting_confirmation);
    g_assert_null(fixture->app.confirmation);
    g_assert_true(g_output_stream_is_closed(fixture->operation.answers));
}

static void test_oversized_review_cannot_be_approved(Fixture *fixture,
                                                   gconstpointer data)
{
    (void)data;
    g_autofree gchar *text = g_strnfill(MAX_REVIEW_BYTES + 1, 'x');
    append_log(&fixture->app, text);
    receive(fixture, "{\"type\":\"confirm\",\"id\":1,\"text\":\"Approve truncated review?\"}");
    g_assert_true(fixture->operation.review_truncated);
    g_assert_nonnull(fixture->app.confirmation);
    g_assert_false(adw_message_dialog_get_response_enabled(fixture->app.confirmation, "accept"));
}

static void test_changed_review_denied(Fixture *fixture, gconstpointer data)
{
    (void)data;
    receive(fixture, "{\"type\":\"log\",\"text\":\"Reviewed settings\"}");
    receive(fixture, "{\"type\":\"confirm\",\"id\":1,\"text\":\"Apply these settings?\"}");
    AdwMessageDialog *dialog = fixture->app.confirmation;
    g_assert_nonnull(dialog);
    g_assert_true(adw_message_dialog_get_response_enabled(dialog, "accept"));
    receive(fixture, "{\"type\":\"log\",\"text\":\"Additional change after review\"}");
    g_assert_false(adw_message_dialog_get_response_enabled(dialog, "accept"));
    /* Simulate a delayed activation bypassing the disabled button. */
    confirmation_response(dialog, "accept", &fixture->app);
    wait_for_answer(fixture);
    GMemoryOutputStream *answers = G_MEMORY_OUTPUT_STREAM(fixture->operation.answers);
    g_assert_cmpmem(g_memory_output_stream_get_data(answers), g_memory_output_stream_get_data_size(answers), "1 no\n", 5);
    gtk_window_destroy(GTK_WINDOW(dialog));
}

static void test_delayed_diagnostic_during_review(Fixture *fixture, gconstpointer data)
{
    (void)data;
    receive(fixture, "{\"type\":\"log\",\"text\":\"Reviewed settings\"}");
    receive(fixture, "{\"type\":\"confirm\",\"id\":1,\"text\":\"Apply these settings?\"}");
    AdwMessageDialog *dialog = fixture->app.confirmation;
    g_assert_nonnull(dialog);
    Reader *reader = &fixture->operation.err;
    const char *message = "late diagnostic";
    g_byte_array_append(reader->line, (const guint8 *)message, strlen(message));
    handle_line(reader);
    g_assert_cmpstr(fixture->operation.review->str, ==, "Reviewed settings\n");
    GtkTextIter start, end;
    gtk_text_buffer_get_bounds(fixture->app.log, &start, &end);
    g_autofree gchar *log = gtk_text_buffer_get_text(fixture->app.log, &start, &end, FALSE);
    g_assert_nonnull(strstr(log, message));
    g_assert_true(adw_message_dialog_get_response_enabled(dialog, "accept"));
    confirmation_response(dialog, "accept", &fixture->app);
    wait_for_answer(fixture);
    GMemoryOutputStream *answers = G_MEMORY_OUTPUT_STREAM(fixture->operation.answers);
    g_assert_cmpmem(g_memory_output_stream_get_data(answers), g_memory_output_stream_get_data_size(answers), "1 yes\n", 6);
    gtk_window_destroy(GTK_WINDOW(dialog));
}

static void test_session_stderr_is_not_structured_data(Fixture *fixture, gconstpointer data)
{
    (void)data;
    Session session = {.app = &fixture->app, .ready = TRUE};
    fixture->app.session = &session;
    session.line = g_byte_array_new();
    fixture->operation.session_operation = TRUE;
    fixture->operation.request_id = 7;
    fixture->operation.data_output = g_string_new("{\"devices\":[]}");
    fixture->operation.done_seen = TRUE;
    fixture->operation.reported_success = TRUE;
    const char *event = "{\"type\":\"stderr\",\"request\":7,\"text\":\"late diagnostic\"}";
    g_byte_array_append(session.line, (const guint8 *)event, strlen(event));
    session_event(&session);
    g_assert_false(fixture->operation.protocol_failed);
    g_assert_false(fixture->operation.input_closed);
    g_assert_cmpstr(fixture->operation.data_output->str, ==, "{\"devices\":[]}");
    g_string_free(fixture->operation.data_output, TRUE);
    fixture->operation.data_output = NULL;
    fixture->app.session = NULL;
    fixture->operation.session_operation = FALSE;
    g_byte_array_unref(session.line);
}

static void test_session_wrong_request_revokes_authority(Fixture *fixture, gconstpointer data)
{
    (void)data;
    Session session = {.app = &fixture->app, .ready = TRUE, .input = fixture->operation.answers};
    session.line = g_byte_array_new();
    fixture->app.session = &session;
    fixture->operation.session_operation = TRUE;
    fixture->operation.request_id = 7;
    const char *event = "{\"type\":\"log\",\"request\":8,\"text\":\"wrong operation\"}";
    g_byte_array_append(session.line, (const guint8 *)event, strlen(event));
    session_event(&session);
    g_assert_true(session.closed);
    g_assert_false(session.ready);
    g_assert_true(g_output_stream_is_closed(session.input));
    fixture->app.session = NULL;
    fixture->operation.session_operation = FALSE;
    g_byte_array_unref(session.line);
}

static void test_lock_dismisses_pending_confirmation(Fixture *fixture, gconstpointer data)
{
    (void)data;
    Session session = {.app = &fixture->app, .ready = TRUE, .input = fixture->operation.answers};
    fixture->app.session = &session;
    fixture->operation.session_operation = TRUE;
    receive(fixture, "{\"type\":\"confirm\",\"id\":1,\"text\":\"Apply this change?\"}");
    g_assert_nonnull(fixture->app.confirmation);
    g_autoptr(GtkWindow) dialog = g_object_ref(GTK_WINDOW(fixture->app.confirmation));
    g_assert_true(gtk_widget_get_visible(GTK_WIDGET(dialog)));
    session_revoke(&fixture->app, "Locked");
    g_assert_false(gtk_widget_get_visible(GTK_WIDGET(dialog)));
    g_assert_null(fixture->app.confirmation);
    g_assert_false(fixture->operation.waiting_confirmation);
    g_assert_true(fixture->operation.input_closed);
    g_assert_true(session.closed);
    g_assert_false(fixture->operation.answer_pending);
    fixture->app.session = NULL;
    fixture->operation.session_operation = FALSE;
}

static void test_suspend_invalidates_queued_replies(Fixture *fixture, gconstpointer data)
{
    (void)data;
    App *app = &fixture->app;
    Session session = {.app = app, .ready = TRUE, .input = fixture->operation.answers};
    session.line = g_byte_array_new();
    app->session = &session;
    app->local_session_ready = TRUE;
    LoginDiscovery old = {.app = app, .generation = app->login_generation};
    g_assert_true(login_current(&old));
    fixture->operation.session_operation = TRUE;
    fixture->operation.request_id = 7;
    fixture->operation.data_output = g_string_new("private result");
    app->alert_topic = "firewall";
    app->alert_targets = g_strsplit("first-review,second-review", ",", -1);
    app->pending_request = g_new0(Request, 1);
    g_queue_push_tail(&session.writes, g_strdup("queued answer"));
    receive(fixture, "{\"type\":\"log\",\"text\":\"private review\"}");
    receive(fixture, "{\"type\":\"confirm\",\"id\":1,\"text\":\"Apply?\"}");
    g_assert_nonnull(app->confirmation);
    g_autoptr(GVariant) sleeping = g_variant_ref_sink(g_variant_new("(b)", TRUE));
    login_signal(NULL, NULL, NULL, NULL, "PrepareForSleep", sleeping, app);
    g_assert_true(session.closed);
    g_assert_false(app->local_session_ready);
    g_assert_null(app->pending_request);
    g_assert_true(g_queue_is_empty(&session.writes));
    g_assert_null(app->alert_topic);
    g_assert_null(app->alert_targets);
    g_assert_null(app->confirmation);
    g_assert_true(fixture->operation.revoked);
    g_assert_cmpuint(fixture->operation.data_output->len, ==, 0);
    g_assert_cmpuint(fixture->operation.review->len, ==, 0);
    app->suspending = FALSE;
    g_assert_false(login_current(&old));
    const char *ready = "{\"type\":\"ready\"}";
    g_byte_array_append(session.line, (const guint8 *)ready, strlen(ready));
    session_event(&session);
    g_assert_false(session.ready);
    receive(fixture, "{\"type\":\"log\",\"text\":\"late review\"}");
    receive(fixture, "{\"type\":\"confirm\",\"id\":2,\"text\":\"Late approval?\"}");
    g_assert_null(app->confirmation);
    g_assert_cmpint(gtk_text_buffer_get_char_count(app->log), ==, 0);
    g_string_free(fixture->operation.data_output, TRUE);
    fixture->operation.data_output = NULL;
    app->session = NULL;
    fixture->operation.session_operation = FALSE;
    g_byte_array_unref(session.line);
}

static void test_close_cancels_only_pending_authentication(Fixture *fixture, gconstpointer data)
{
    (void)data;
    /* A harmless child ignores stdin like pkexec during authentication. EOF
     * alone cannot make it exit. After READY or after any request, even this
     * child must be left to finish without a signal. */
    const struct { gboolean ready; guint64 requests; gboolean cancelled; } states[] = {
        {FALSE, 0, TRUE}, {TRUE, 0, FALSE}, {FALSE, 1, FALSE}
    };
    for (guint i = 0; i < G_N_ELEMENTS(states); i++) {
        g_autoptr(GError) error = NULL;
        g_autoptr(GSubprocess) process = g_subprocess_new(G_SUBPROCESS_FLAGS_STDIN_PIPE |
            G_SUBPROCESS_FLAGS_STDOUT_SILENCE | G_SUBPROCESS_FLAGS_STDERR_SILENCE,
            &error, "/bin/sleep", "0.2", NULL);
        g_assert_no_error(error);
        Session session = {.app = &fixture->app, .process = process,
            .input = g_subprocess_get_stdin_pipe(process), .ready = states[i].ready,
            .next_request = states[i].requests};
        fixture->app.session = &session;
        session_revoke(&fixture->app, "Closed");
        g_assert_true(g_subprocess_wait(process, NULL, &error));
        g_assert_no_error(error);
        g_assert_cmpint(g_subprocess_get_if_signaled(process), ==, states[i].cancelled);
        if (states[i].cancelled) g_assert_cmpint(g_subprocess_get_term_sig(process), ==, SIGTERM);
        else g_assert_true(g_subprocess_get_successful(process));
        fixture->app.session = NULL;
    }
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    adw_init();
    g_test_add("/ui-lifecycle/next-confirm-before-write-callback", Fixture, NULL,
               fixture_setup, test_next_confirmation_before_write_callback, fixture_teardown);
    g_test_add("/ui-lifecycle/result-metadata", Fixture, NULL,
               fixture_setup, test_result_metadata, fixture_teardown);
    g_test_add("/ui-lifecycle/done-before-write-callback", Fixture, NULL,
               fixture_setup, test_done_before_write_callback, fixture_teardown);
    g_test_add("/ui-lifecycle/exact-review-visible", Fixture, NULL,
               fixture_setup, test_confirmation_contains_exact_review, fixture_teardown);
    g_test_add("/ui-lifecycle/stale-confirmation-denied", Fixture, NULL,
               fixture_setup, test_stale_confirmation_denied, fixture_teardown);
    g_test_add("/ui-lifecycle/truncated-review-denied", Fixture, NULL,
               fixture_setup, test_oversized_review_cannot_be_approved, fixture_teardown);
    g_test_add("/ui-lifecycle/delayed-diagnostic", Fixture, NULL,
               fixture_setup, test_delayed_diagnostic_during_review, fixture_teardown);
    g_test_add("/ui-lifecycle/changed-review-denied", Fixture, NULL,
               fixture_setup, test_changed_review_denied, fixture_teardown);
    g_test_add("/ui-lifecycle/session-stderr-excluded-from-data", Fixture, NULL,
               fixture_setup, test_session_stderr_is_not_structured_data, fixture_teardown);
    g_test_add("/ui-lifecycle/session-correlation-revokes-authority", Fixture, NULL,
               fixture_setup, test_session_wrong_request_revokes_authority, fixture_teardown);
    g_test_add("/ui-lifecycle/lock-dismisses-pending-confirmation", Fixture, NULL,
               fixture_setup, test_lock_dismisses_pending_confirmation, fixture_teardown);
    g_test_add("/ui-lifecycle/suspend-rejects-stale-replies", Fixture, NULL,
               fixture_setup, test_suspend_invalidates_queued_replies, fixture_teardown);
    g_test_add("/ui-lifecycle/close-cancels-only-pending-authentication", Fixture, NULL,
               fixture_setup, test_close_cancels_only_pending_authentication, fixture_teardown);
    return g_test_run();
}
