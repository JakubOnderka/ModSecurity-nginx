/*
 * ModSecurity connector for nginx, http://www.modsecurity.org/
 * Copyright (c) 2015 Trustwave Holdings, Inc. (http://www.trustwave.com/)
 *
 * You may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * If any of the files related to licensing are missing or if you have any
 * other questions related to licensing please contact Trustwave Holdings, Inc.
 * directly using the email address security@modsecurity.org.
 *
 */

#include <ngx_config.h>

#include "ngx_http_modsecurity_common.h"

void
ngx_http_modsecurity_request_read(ngx_http_request_t *r)
{
    ngx_http_modsecurity_ctx_t *ctx;

    ctx = ngx_http_get_module_ctx(r, ngx_http_modsecurity_module);

    if (ctx->waiting_more_body)
    {
        ctx->waiting_more_body = 0;
        r->write_event_handler = ngx_http_core_run_phases;
        ngx_http_core_run_phases(r);
    }
}


ngx_int_t
ngx_http_modsecurity_pre_access_handler(ngx_http_request_t *r)
{
    int                           ret;
    int                           appended;
    ngx_http_modsecurity_ctx_t   *ctx;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "modsecurity: entering preaccess phase");

    ctx = ngx_http_get_module_ctx(r, ngx_http_modsecurity_module);

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "modsecurity: preaccess phase, recovering ctx: %p", ctx);

    if (ctx == NULL) {
        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "modsecurity: preaccess phase has no context");
        return NGX_DECLINED;
    }

    if (ctx->request_body_processed || ctx->intervention_triggered) {
        return NGX_DECLINED;
    }

    if (ctx->waiting_more_body == 1) {
        /*
         * Only the post handler can normally resume the phases while the body
         * is pending.  Re-entry here means nginx rejected the read and will
         * not invoke it, for example on an error_page or post_action pass.
         */
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "modsecurity: request body read failed before the "
                       "post handler, count: %ui", r->main->count);
        ctx->waiting_more_body = 0;
        ctx->request_body_processed = 1;

        return NGX_DECLINED;
    }

    if (ctx->body_requested == 0) {
        ngx_int_t rc = NGX_OK;

        ctx->body_requested = 1;

        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "modsecurity: reading request body, count: %ui",
                       r->main->count);
        rc = ngx_http_read_client_request_body(r,
            ngx_http_modsecurity_request_read);
        if (rc == NGX_ERROR || rc >= NGX_HTTP_SPECIAL_RESPONSE) {
#if (nginx_version < 1002006) ||                                             \
    (nginx_version >= 1003000 && nginx_version < 1003009)
            r->main->count--;
#endif

            return rc;
        }

        /*
         * Release the reference acquired by ngx_http_read_client_request_body()
         * here.  nginx may reject the body without calling the post handler.
         */
#if defined(nginx_version) && nginx_version >= 8011
        r->main->count--;
#endif

        if (rc == NGX_AGAIN) {
            ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "modsecurity: waiting for more request body data");
            ctx->waiting_more_body = 1;
            return NGX_DONE;
        }
    }

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "modsecurity: request body is ready for processing");

    r->write_event_handler = ngx_http_core_run_phases;

    if (r->request_body == NULL) {
        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "modsecurity: request has no body structure");
    } else if (r->request_body->temp_file != NULL) {
        ngx_temp_file_t *temp_file = r->request_body->temp_file;
        off_t offset = 0;
        u_char buffer[8192];

        /* Ordinary spill files may already be unlinked on Unix. */
        while (offset < temp_file->offset) {
            size_t size = (size_t) ngx_min(
                (off_t) sizeof(buffer), temp_file->offset - offset);
            ssize_t n = ngx_read_file(&temp_file->file, buffer, size,
                offset);

            if (n == NGX_ERROR || n == 0) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                    "modsecurity: failed to read request body file "
                    "\"%V\" at offset %O", &temp_file->file.name, offset);
                return NGX_HTTP_INTERNAL_SERVER_ERROR;
            }

            appended = msc_append_request_body(ctx->modsec_transaction, buffer,
                (size_t) n);
            offset += n;

            ret = ngx_http_modsecurity_process_intervention(ctx, r);
            if (ret > 0) {
                return ret;
            }
            /* ProcessPartial reports zero after accepting the final prefix. */
            if (appended == 0) {
                break;
            }
        }
    } else {
        ngx_chain_t *chain = r->request_body->bufs;

        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "modsecurity: inspecting in-memory request body");

        while (chain) {
            u_char *data = chain->buf->pos;

            appended = msc_append_request_body(ctx->modsec_transaction, data,
                chain->buf->last - data);

            ret = ngx_http_modsecurity_process_intervention(ctx, r);
            if (ret > 0) {
                return ret;
            }
            if (appended == 0 || chain->buf->last_buf) {
                break;
            }
            chain = chain->next;
        }
    }

    msc_process_request_body(ctx->modsec_transaction);
    ctx->request_body_processed = 1;

    ret = ngx_http_modsecurity_process_intervention(ctx, r);
    if (r->error_page) {
        return NGX_DECLINED;
    }
    if (ret > 0) {
        return ret;
    }

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "modsecurity: request body inspection complete");
    return NGX_DECLINED;
}
