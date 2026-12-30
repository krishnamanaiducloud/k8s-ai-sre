const ReactGlobal = globalThis.React;

function withKey(props, key) {
  if (key === undefined || key === null) return props;
  return Object.assign({}, props, { key });
}

export const Fragment = ReactGlobal.Fragment;

export function jsx(type, props, key) {
  return ReactGlobal.createElement(type, withKey(props, key));
}

export const jsxs = jsx;
export const jsxDEV = jsx;
