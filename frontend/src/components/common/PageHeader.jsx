import React from 'react';
export default function PageHeader({eyebrow='SECURITY OPERATIONS',title,description,actions}){return <div className="welcome-row"><div><div className="eyebrow">{eyebrow}</div><h1>{title}</h1><p>{description}</p></div>{actions&&<div className="welcome-actions">{actions}</div>}</div>}
