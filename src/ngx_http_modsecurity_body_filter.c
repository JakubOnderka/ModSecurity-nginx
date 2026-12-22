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

static ngx_http_output_body_filter_pt ngx_http_next_body_filter;

static ngx_int_t
ngx_http_modsecurity_drop_body(ngx_http_request_t *r, ngx_chain_t *in)
{
    ngx_chain_t *chain;

    for (chain = in; chain != NULL; chain = chain->next) {
        chain->buf->pos = chain->buf->last;
        chain->buf->file_pos = chain->buf->file_last;
    }

    if (r->connection->buffered) {
        return ngx_http_next_body_filter(r, NULL);
    }

    return NGX_OK;
}


static void
ngx_http_modsecurity_header_only_after_page(ngx_http_request_t *r)
{
    /* Stop eligible handlers after a delayed 412 page replaces their response. */
    if (r->filter_finalize
        && r->headers_out.status == NGX_HTTP_PRECONDITION_FAILED
        && (r->content_handler == NULL || ngx_http_modsecurity_cache_hit(r)))
    {
        r->header_only = 1;
    }
}


ngx_int_t
ngx_http_modsecurity_body_filter_init(void)
{
    ngx_http_next_body_filter = ngx_http_top_body_filter;
    ngx_http_top_body_filter = ngx_http_modsecurity_body_filter;

    return NGX_OK;
}

ngx_int_t
ngx_http_modsecurity_body_filter(ngx_http_request_t *r, ngx_chain_t *in)
{
    ngx_buf_t                   *buf;
    ngx_chain_t                 *chain;
    ngx_http_modsecurity_ctx_t  *ctx;
    ngx_http_modsecurity_conf_t *mcf;
    ngx_uint_t                   last_buf = 0;
    ngx_int_t                    rc;
    int                          ret;

    if (in == NULL) {
        return ngx_http_next_body_filter(r, in);
    }

    mcf = ngx_http_get_module_loc_conf(r, ngx_http_modsecurity_module);
    if (mcf == NULL || mcf->enable != 1) {
        return ngx_http_next_body_filter(r, in);
    }

    ctx = ngx_http_get_module_ctx(r, ngx_http_modsecurity_module);

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "modsecurity: body filter, recovering ctx: %p", ctx);

    if (ctx == NULL) {
        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "modsecurity: body filter has no context");
        return ngx_http_next_body_filter(r, in);
    }

    if (ctx->response_replaced) {
        return ngx_http_modsecurity_drop_body(r, in);
    }

    if (ctx->intervention_triggered) {
        if (ctx->intervention_page_sent) {
            return ngx_http_modsecurity_drop_body(r, in);
        }

        for (chain = in; chain != NULL; chain = chain->next) {
            if (chain->buf->last_buf) {
                ctx->intervention_page_sent = 1;
                break;
            }
        }

        rc = ngx_http_next_body_filter(r, in);

        if (ctx->intervention_page_sent) {
            ngx_http_modsecurity_header_only_after_page(r);
        }

        return rc;
    }

    if (ctx->response_body_processed) {
        return ngx_http_modsecurity_drop_body(r, in);
    }

    if (ctx->modsec_transaction == NULL) {
        return ngx_http_next_body_filter(r, in);
    }

    for (chain = in; chain != NULL; chain = chain->next) {
        buf = chain->buf;

        if (buf->pos != buf->last && !ctx->response_body_encoded) {
            msc_append_response_body(ctx->modsec_transaction,
                buf->pos, buf->last - buf->pos);
            ret = ngx_http_modsecurity_process_intervention(ctx, r);
            if (ret > 0) {
                ctx->intervention_triggered = 1;
                return ngx_http_filter_finalize_request(r,
                    &ngx_http_modsecurity_module, ret);
            }
        }

        last_buf = buf->last_buf;
        if (!last_buf) {
            continue;
        }

        msc_process_response_body(ctx->modsec_transaction);
        ctx->response_body_processed = 1;
        ret = ngx_http_modsecurity_process_intervention(ctx, r);
        if (ret > 0) {
            ctx->intervention_triggered = 1;
            return ret;
        }
        if (ret < 0) {
            ctx->intervention_triggered = 1;
            return ngx_http_filter_finalize_request(r,
                &ngx_http_modsecurity_module, NGX_HTTP_INTERNAL_SERVER_ERROR);
        }
    }
    if (!last_buf) {
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "modsecurity: response body buffer is incomplete, "
                       "ctx: %p", ctx);
    }

    rc = ngx_http_next_body_filter(r, in);

    if (last_buf) {
        ngx_http_modsecurity_header_only_after_page(r);
    }

    return rc;
}
