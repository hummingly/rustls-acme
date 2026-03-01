use async_io::Async;
use futures_rustls::{
    pki_types::{InvalidDnsNameError, ServerName},
    rustls::ClientConfig,
    TlsConnector,
};
use hyper::{
    body::{Body, Incoming},
    client::conn::http1,
    http::{
        header,
        uri::{PathAndQuery, Scheme, Uri},
        Method, Request, Response, Version,
    },
};
use pin_project_lite::pin_project;
use smol_hyper::rt::FuturesIo;
use std::{
    convert::TryFrom,
    future::Future,
    io, mem,
    net::{IpAddr, TcpStream, ToSocketAddrs},
    pin::Pin,
    sync::Arc,
    task::Poll,
};
use thiserror::Error;

pub(crate) async fn https(
    client_config: &Arc<ClientConfig>,
    url: impl AsRef<str>,
    method: Method,
    body: Option<String>,
) -> Result<Response<String>, HttpsRequestError> {
    let uri = Uri::try_from(url.as_ref()).map_err(hyper::http::Error::from)?;

    if let Some(scheme) = uri.scheme() {
        if scheme != &Scheme::HTTPS {
            return Err(HttpsRequestError::UnexpectedScheme);
        }
    }

    let Some(authority) = uri.authority() else {
        return Err(HttpsRequestError::UndefinedHost);
    };
    let domain = ServerName::try_from(authority.host()).map(|name| name.to_owned())?;
    let port = authority.port_u16().unwrap_or(443);

    let request = Request::builder()
        .method(method)
        .uri(uri.path_and_query().map_or(PathAndQuery::from_static("/"), |path_and_query| {
            if path_and_query.as_str().is_empty() {
                PathAndQuery::from_static("/")
            } else {
                path_and_query.clone()
            }
        }))
        .version(Version::HTTP_11)
        .header(header::HOST, authority.as_str());
    let request = if let Some(body) = body {
        request
            .header(header::CONTENT_TYPE, "application/jose+json")
            .header(header::CONTENT_LENGTH, body.len())
            .body(body)
    } else {
        request.header(header::CONTENT_LENGTH, 0).body(String::new())
    }?;

    let tls = TlsConnector::from(Arc::clone(client_config));
    let stream = Async::<TcpStream>::connect(match &domain {
        ServerName::DnsName(dns_name) => (dns_name.as_ref(), port).to_socket_addrs()?.next().unwrap(),
        ServerName::IpAddress(ip_addr) => (IpAddr::from(*ip_addr), port).into(),
        _ => unreachable!(),
    })
    .await?;
    let io = tls.connect(domain, stream).await?;
    let (mut sender, connection) = http1::handshake(FuturesIo::new(io)).await?;

    let response = SingleExchange {
        connection,
        send_request: Some(sender.send_request(request)),
        response: None,
        body: Vec::new(),
    }
    .await?;

    let (parts, body) = response.into_parts();
    let status = parts.status;
    let body = match String::from_utf8(body) {
        Ok(body) => body,
        Err(_) => {
            return Err(HttpsRequestError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "stream did not contain valid UTF-8",
            )))
        }
    };

    if !status.is_success() {
        return Err(HttpsRequestError::Non2xxStatus {
            status_code: status.as_u16(),
            body,
        });
    }

    Ok(Response::from_parts(parts, body))
}

#[derive(Error, Debug)]
pub enum HttpsRequestError {
    #[error("io error: {0:?}")]
    Io(#[from] io::Error),
    #[error("invalid dns name: {0:?}")]
    InvalidDnsName(#[from] InvalidDnsNameError),
    #[error("http error: {0:?}")]
    Http(Box<dyn std::error::Error + Send + Sync + 'static>),
    #[error("non 2xx http status: {status_code} {body:?}")]
    Non2xxStatus { status_code: u16, body: String },
    #[error("could not determine host from url")]
    UndefinedHost,
    #[error("scheme is not HTTPS")]
    UnexpectedScheme,
}

impl From<hyper::Error> for HttpsRequestError {
    fn from(e: hyper::Error) -> Self {
        Self::Http(e.into())
    }
}

impl From<hyper::http::Error> for HttpsRequestError {
    fn from(e: http::Error) -> Self {
        Self::Http(e.into())
    }
}

pin_project! {
    pub struct SingleExchange<CF, SRF> {
        #[pin]
        connection: CF,
        #[pin]
        send_request: Option<SRF>,
        #[pin]
        response: Option<Response<Incoming>>,
        body: Vec<u8>,
    }
}

impl<CF, SRF> Future for SingleExchange<CF, SRF>
where
    CF: Future<Output = Result<(), hyper::Error>>,
    SRF: Future<Output = Result<Response<Incoming>, hyper::Error>>,
{
    type Output = Result<Response<Vec<u8>>, hyper::Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();

        if let Poll::Ready(Err(error)) = this.connection.poll(cx) {
            return Poll::Ready(Err(error));
        }

        if let Some(future) = this.send_request.as_mut().as_pin_mut() {
            if let Poll::Ready(result) = future.poll(cx) {
                match result {
                    Ok(response) => {
                        *this.response = Some(response);
                        this.send_request.set(None);
                    }
                    Err(error) => return Poll::Ready(Err(error)),
                }
            }
        }

        if let Some(response) = this.response.as_mut().as_pin_mut() {
            if let Poll::Ready(frame) = response.poll_frame(cx) {
                match frame {
                    Some(result) => match result {
                        Ok(frame) => {
                            if let Some(chunk) = frame.data_ref() {
                                this.body.extend_from_slice(chunk);
                            }
                        }
                        Err(error) => return Poll::Ready(Err(error)),
                    },
                    None => {
                        if let Some(response) = this.response.take() {
                            let (parts, _) = response.into_parts();
                            let body = mem::take(this.body);
                            let response = Response::from_parts(parts, body);
                            return Poll::Ready(Ok(response));
                        }
                    }
                }
            }
        }

        Poll::Pending
    }
}
